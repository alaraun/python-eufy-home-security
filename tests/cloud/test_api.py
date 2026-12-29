"""EufyCloudApi: login, devices, owner id, cipher, push token."""

from __future__ import annotations

import asyncio
import gc
import json
import logging
import time
from collections.abc import Callable
from typing import Any, cast

import aiohttp
import pytest
from aioresponses import CallbackResult, aioresponses

from eufy_home_security._logging import set_secret_logging
from eufy_home_security.cloud import const, crypto
from eufy_home_security.cloud.api import CipherKeys, EufyCloudApi, _check_owner_id, _Identity
from eufy_home_security.cloud.models import CloudFace, LoginCaptcha, UserIdSource
from eufy_home_security.cloud.status import LoginNeed, SessionState
from eufy_home_security.exceptions import (
    AuthenticationError,
    CipherKeyMissingError,
    CipherUnavailableError,
    CloudApiError,
    CommunicationError,
    EmptyResponseError,
    EufySecurityError,
    KeyExchangeRefusedError,
    LoginChallengeError,
    LoginLimitedError,
    LoginVerificationError,
    NoCachedSessionError,
    ProtocolError,
    RateLimitedError,
    RefreshCooldownError,
    SessionRejectedError,
    SessionReplacedError,
    UnsupportedError,
)
from eufy_home_security.install import InstallState
from eufy_home_security.storage import MemoryStore, SessionCache
from eufy_home_security.testing import SYNTHETIC
from tests.json_depth import past_the_bound

from .conftest import (
    FAKE_AUTH_TOKEN,
    FAKE_ECC_KEY,
    FAKE_OWNER_ID,
    FAKE_PENDING_TOKEN,
    MEGA_REALM,
    SECURITY_REALM,
    FakeMega,
)


def _api(session: aiohttp.ClientSession, cache: SessionCache) -> EufyCloudApi:
    return EufyCloudApi(session, cache, SYNTHETIC.email, SYNTHETIC.password, region="eu")


def _devices_url(fake_mega: FakeMega) -> str:
    return f"https://{const.cluster_host('house', fake_mega.region)}{const.DEVICES_PATH}"


async def test_login_happy_path_caches_session(fake_mega: FakeMega, cache: SessionCache) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            assert api.user_id == SYNTHETIC.account_id
            assert api.user_name == "user"
            # A second login reuses the cached session — no new login round trip.
            await api.async_login()
    assert fake_mega.login_calls == 1
    assert cache.cloud_session("eu")["auth_token"]
    assert cache.cloud_session("eu")["mega_domain"] == "mega-eu-pr.eufy.com"


async def test_password_callable_is_awaited_only_for_a_real_login(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    asked = 0

    async def ask() -> str:
        nonlocal asked
        asked += 1
        return SYNTHETIC.password

    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = EufyCloudApi(session, cache, SYNTHETIC.email, ask, region="eu")
            await api.async_login()
            await api.async_login()  # cached: the password is not needed again
    assert fake_mega.login_calls == 1
    assert asked == 1


async def test_a_cache_layout_change_logs_in_again_with_the_cached_password(
    fake_mega: FakeMega,
) -> None:
    store = MemoryStore()
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            cache = SessionCache(store, SYNTHETIC.email)
            await _api(session, cache).async_login()
            assert cache.password == SYNTHETIC.password
            doc = await store.async_load()
            assert doc is not None
            await store.async_save({**doc, "version": 0})  # a library update changed the layout

            upgraded = SessionCache(store, SYNTHETIC.email)
            await upgraded.async_load()
            assert upgraded.section("cloud") == {}
            await EufyCloudApi(
                session, upgraded, SYNTHETIC.email, None, region="eu"
            ).async_get_devices()
    assert fake_mega.login_calls == 2  # one login cycle, nobody asked


async def test_without_a_password_or_a_cached_one_nothing_is_sent(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(AuthenticationError, match="no password"):
                await EufyCloudApi(session, cache, SYNTHETIC.email, None, region="eu").async_login()
        assert not mock.requests


async def test_a_given_password_wins_over_the_cached_one_and_replaces_it(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    cache.set_password("old-password")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            await EufyCloudApi(
                session, cache, SYNTHETIC.email, "new-password", region="eu"
            ).async_login()
    assert cache.password == "new-password"


async def test_a_cached_password_spares_the_prompt(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    cache.set_password(SYNTHETIC.password)

    async def ask() -> str:
        raise AssertionError("prompted although a password is cached")

    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            await EufyCloudApi(session, cache, SYNTHETIC.email, ask, region="eu").async_login()
    assert fake_mega.login_calls == 1


@pytest.mark.parametrize(
    ("given", "kept"),
    [(None, None), ("typo", SYNTHETIC.password)],  # only a rejected *cached* password is dropped
)
async def test_a_rejected_cached_password_is_forgotten(
    fake_mega: FakeMega, cache: SessionCache, given: str | None, kept: str | None
) -> None:
    cache.set_password(SYNTHETIC.password)
    fake_mega.login_code = int(const.CloudCode.EMAIL_OR_PASSWORD_ERROR)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(AuthenticationError):
                await EufyCloudApi(
                    session, cache, SYNTHETIC.email, given, region="eu"
                ).async_login()
    assert cache.password == kept


async def test_a_login_challenge_keeps_the_cached_password(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    cache.set_password(SYNTHETIC.password)
    fake_mega.login_code = int(const.CloudCode.NEED_VERIFY_CODE)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(LoginChallengeError):
                await EufyCloudApi(session, cache, SYNTHETIC.email, None, region="eu").async_login()
    assert cache.password == SYNTHETIC.password


async def test_cached_session_survives_a_fresh_instance(fake_mega: FakeMega) -> None:
    store = MemoryStore()
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_load()
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            await _api(session, cache).async_login()
            await cache.async_save()

            cache2 = SessionCache(store, SYNTHETIC.email)
            await cache2.async_load()
            await _api(session, cache2).async_login()
    assert fake_mega.login_calls == 1  # the second instance read the cache


async def test_verify_code_challenge(fake_mega: FakeMega, cache: SessionCache) -> None:
    fake_mega.login_code = int(const.CloudCode.NEED_VERIFY_CODE)
    fake_mega.login_extra = {"login_id": "lid-42"}
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(LoginChallengeError) as exc:
                await _api(session, cache).async_login()
    assert exc.value.kind == "verify_code"
    assert exc.value.login_id == "lid-42"
    assert not exc.value.code_requested  # an answer without a token asks for nothing
    assert fake_mega.code_requests == []


async def test_a_pending_two_step_login_is_a_challenge_not_a_session(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """Code 0 with ``fa_info.step`` 26052: the code is asked for under the pending
    token, nothing is stored, and the answer to the region that asked logs in."""
    fake_mega.two_step = {"eu"}
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError) as exc:
                await api.async_login()
            pending_session = dict(cache.cloud_session("eu"))
            pending_password = cache.password
            devices_before = sum(1 for name, _ in fake_mega.calls if name == "devices")
            await api.async_login(verify_code="123456", login_id=exc.value.login_id)
            devices = await api.async_get_devices()
    challenge = exc.value
    assert (challenge.kind, challenge.code, challenge.region) == ("verify_code", 26052, "eu")
    assert challenge.code_requested
    assert "auth_token" not in pending_session
    assert pending_password is None
    assert devices_before == 0
    assert fake_mega.code_requests == [
        (
            FAKE_PENDING_TOKEN,
            {
                "transaction": fake_mega.code_requests[0][1]["transaction"],
                "message_type": 2,
                "biz_type": 1004,
                "captcha_id": "",
                "answer": "",
            },
        )
    ]
    answer = [p for name, p in fake_mega.calls if name == "login"][-1]
    assert (answer["verify_code"], answer["login_id"]) == ("123456", "")
    assert cache.cloud_session("eu")["auth_token"] == FAKE_AUTH_TOKEN
    assert [d.device_sn for d in devices] == [SYNTHETIC.station_sn]


_APP_ANSWER_FIELDS = {"email", "password", "ab", "client_secret_info", "verify_code", "login_id"}


def _logins(fake_mega: FakeMega) -> list[tuple[dict[str, Any], dict[str, str]]]:
    """Each login's decrypted body with its request headers, in order."""
    bodies = [payload for name, payload in fake_mega.calls if name == "login"]
    return list(zip(bodies, fake_mega.headers.get("login", []), strict=True))


def _pending_logins(cache: SessionCache) -> dict[str, Any]:
    return dict(cache.section("cloud").get("pending_logins") or {})


async def test_a_verify_code_answer_is_sent_inside_the_pending_login(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """The answer reuses the challenge's key identity, carries its pending token and
    ``gtoken``, the same password wrap, and only the fields the app sends."""
    fake_mega.two_step = {"eu"}
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            assert set(_pending_logins(cache)) == {"eu"}
            exchanges = sum(1 for endpoint, _ in fake_mega.region_calls if endpoint == "exchange")
            await api.async_login(verify_code="123456")
    assert sum(1 for endpoint, _ in fake_mega.region_calls if endpoint == "exchange") == exchanges
    (first, first_headers), (answer, headers) = _logins(fake_mega)
    assert "x-auth-token" not in first_headers
    assert headers["x-key-ident"] == first_headers["x-key-ident"]
    assert headers["x-auth-token"] == headers["authorization"] == FAKE_PENDING_TOKEN
    assert headers["gtoken"] == crypto.gtoken(SYNTHETIC.account_id)
    assert set(answer) == _APP_ANSWER_FIELDS
    assert answer["client_secret_info"] == first["client_secret_info"]
    assert answer["password"] == first["password"]
    assert (answer["ab"], answer["verify_code"], answer["login_id"]) == (first["ab"], "123456", "")
    assert cache.cloud_session("eu")["auth_token"] == FAKE_AUTH_TOKEN
    assert cache.cloud_session("eu")["key_ident"] == first_headers["x-key-ident"]
    assert _pending_logins(cache) == {}


async def test_a_pending_login_survives_a_new_instance(fake_mega: FakeMega) -> None:
    """A config flow answers on a new instance: the pending login comes from the store."""
    store = MemoryStore()
    with aioresponses() as mock:
        fake_mega.two_step = {"eu"}
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            cache = SessionCache(store, SYNTHETIC.email)
            await cache.async_load()
            with pytest.raises(LoginChallengeError):
                await _api(session, cache).async_login()

            reloaded = SessionCache(store, SYNTHETIC.email)
            await reloaded.async_load()
            await _api(session, reloaded).async_login(verify_code="123456")
    (first, first_headers), (answer, headers) = _logins(fake_mega)
    assert headers["x-key-ident"] == first_headers["x-key-ident"]
    assert headers["x-auth-token"] == FAKE_PENDING_TOKEN
    assert answer["client_secret_info"] == first["client_secret_info"]
    assert set(answer) == _APP_ANSWER_FIELDS
    assert reloaded.cloud_session("eu")["auth_token"] == FAKE_AUTH_TOKEN


async def test_a_lapsed_pending_login_answers_with_a_new_login(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.two_step = {"eu"}
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            _pending_logins(cache)["eu"]["expires_at"] = time.time() - 1
            await api.async_login(verify_code="123456")
    (first, first_headers), (answer, headers) = _logins(fake_mega)
    assert headers["x-key-ident"] != first_headers["x-key-ident"]
    assert "x-auth-token" not in headers
    assert answer["client_secret_info"] != first["client_secret_info"]
    assert (answer["answer"], answer["captcha_id"], answer["verify_code"]) == ("", "", "123456")


def test_a_pending_login_lapses_at_its_expiry(
    cache: SessionCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1_000_000.0
    monkeypatch.setattr(time, "time", lambda: now)
    entry = {
        "key_ident": "kid",
        "shared_key": "00" * 32,
        "auth_token": FAKE_PENDING_TOKEN,
        "user_id": SYNTHETIC.account_id,
        "client_public_key": "04" + "11" * 64,
        "secret": "22" * 32,
        "ab": "eu",
        "expires_at": now + 1,
    }
    cache.section("cloud")["pending_logins"] = {"eu": entry}
    api = EufyCloudApi(cast(Any, None), cache, SYNTHETIC.email, SYNTHETIC.password)
    pending = api._pending_login("eu")
    assert pending is not None
    assert (pending.identity.auth_token, pending.secret, pending.ab) == (
        FAKE_PENDING_TOKEN,
        bytes.fromhex("22" * 32),
        "eu",
    )
    entry["expires_at"] = now
    assert api._pending_login("eu") is None
    entry["expires_at"] = now + 1
    entry["secret"] = "not hex"
    assert api._pending_login("eu") is None


@pytest.mark.parametrize(
    "refusal",
    [
        (200, {"code": int(const.CloudCode.EMAIL_OR_PASSWORD_ERROR), "msg": "Failed to login."}),
        (401, {"code": 401, "msg": "expired"}),
        (463, {"code": int(const.CloudCode.NEED_NEGOTIATE_KEY), "msg": "get identity error"}),
    ],
)
@pytest.mark.parametrize("kept", [True, False], ids=["pending", "new-login"])
async def test_a_refused_verify_code_answer_keeps_the_password(
    fake_mega: FakeMega,
    cache: SessionCache,
    refusal: tuple[int, dict[str, Any]],
    kept: bool,
) -> None:
    """The challenge's login accepted the password: a refused answer raises
    LoginVerificationError, keeps the cached password, drops the pending login and
    logs in no more."""
    cache.set_password(SYNTHETIC.password)
    fake_mega.two_step = {"eu"}
    fake_mega.answer_error = refusal
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = EufyCloudApi(session, cache, SYNTHETIC.email, None, region="eu")
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            if not kept:
                cache.section("cloud")["pending_logins"].clear()
            with pytest.raises(LoginVerificationError) as exc:
                await api.async_login(verify_code="123456")
    assert (exc.value.code, exc.value.region) == (refusal[1]["code"], "eu")
    assert cache.password == SYNTHETIC.password
    assert _pending_logins(cache) == {}
    assert "eu" not in cache.section("cloud").get("challenges", {})
    assert api._challenge_region is None
    # A re-key answer to a code answered as a new login is sent once more first.
    assert fake_mega.login_calls == (3 if not kept and refusal[0] == 463 else 2)


async def test_a_verify_code_answer_sends_the_challenge_ab_once(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """The answer carries the challenge login's ``ab``; a plain body-code refusal is not
    sent again with the region as ``ab``."""
    fake_mega.two_step = {"eu"}
    fake_mega.answer_error = (200, {"code": int(const.CloudCode.INPUT_PARAM_INVALID), "msg": "x"})
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            _pending_logins(cache)["eu"]["ab"] = "FR"
            with pytest.raises(CloudApiError) as exc:
                await api.async_login(verify_code="123456")
    assert type(exc.value) is CloudApiError
    assert [body["ab"] for body, _headers in _logins(fake_mega)][1:] == ["FR"]


@pytest.mark.parametrize("where", ["validate_email", "login"])
async def test_a_rekey_answer_to_a_login_sends_it_again_under_a_new_key_exchange(
    fake_mega: FakeMega, cache: SessionCache, where: str
) -> None:
    """As the app re-keys and resends any request answered HTTP 463: one more key
    exchange and the same login, counted once in the budget, the password kept."""
    cache.set_password(SYNTHETIC.password)
    _rekey_once(fake_mega, where)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            await EufyCloudApi(session, cache, SYNTHETIC.email, None, region="eu").async_login()
    first, fresh = _idents(fake_mega, "validate_email")
    assert fresh != first
    assert _idents(fake_mega, "login")[-1] == fresh
    # The country lookup's exchange, the login's and the re-key's.
    assert (_exchanges(fake_mega), _logins_counted(cache)) == (3, 1)
    assert cache.cloud_session("eu")["key_ident"] == fresh
    assert cache.password == SYNTHETIC.password


async def test_a_login_answered_http_401_keeps_the_cached_password(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """HTTP 401 without a body code is a rejected session, not rejected credentials;
    its code is the status."""
    cache.set_password(SYNTHETIC.password)
    fake_mega.status_once["login"] = (401, {})
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(SessionRejectedError) as caught:
                await EufyCloudApi(session, cache, SYNTHETIC.email, None, region="eu").async_login()
    assert caught.value.code == 401
    assert cache.password == SYNTHETIC.password


async def test_a_successful_answer_clears_the_challenge_scope(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.two_step = {"eu"}
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            assert api._challenge_region == "eu"
            await api.async_login(verify_code="123456")
    assert api._challenge_region is None


async def test_a_login_logs_neither_the_email_nor_the_password(
    fake_mega: FakeMega, cache: SessionCache, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.cloud.api")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            await _api(session, cache).async_login()
    logged = "\n".join(
        r.getMessage() for r in caplog.records if r.name == "eufy_home_security.cloud.api"
    )
    assert "logging in to the eufy cloud as" in logged
    assert SYNTHETIC.email not in logged
    assert SYNTHETIC.password not in logged


async def test_a_wrong_code_keeps_the_pending_login(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """A wrong code (26050) asks again; the next answer still goes inside the pending login."""
    fake_mega.two_step = {"eu"}
    fake_mega.answer_error = (200, {"code": int(const.CloudCode.VERIFY_CODE_ERROR), "msg": "x"})
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            with pytest.raises(LoginChallengeError) as exc:
                await api.async_login(verify_code="000000")
            fake_mega.answer_error = None
            await api.async_login(verify_code="123456")
    assert (exc.value.kind, exc.value.code) == ("verify_code", 26050)
    first_ident = _logins(fake_mega)[0][1]["x-key-ident"]
    assert [headers["x-key-ident"] for _body, headers in _logins(fake_mega)] == [first_ident] * 3
    assert cache.cloud_session("eu")["auth_token"] == FAKE_AUTH_TOKEN


async def test_a_challenge_without_a_pending_token_drops_the_pending_login(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.two_step = {"eu"}
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            assert set(_pending_logins(cache)) == {"eu"}
            fake_mega.login_code = int(const.CloudCode.NEED_VERIFY_CODE)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
    assert _pending_logins(cache) == {}


_CAPTCHA_ANSWER_FIELDS = _APP_ANSWER_FIELDS | {"answer", "captcha_id"}


def _captcha_challenged(fake_mega: FakeMega, where: str) -> None:
    """Make the next login's account check (``check``) or login (``login``) ask for a captcha."""
    captcha = int(const.CloudCode.LOGIN_NEED_CAPTCHA)
    if where == "login":
        fake_mega.login_code = captcha
    else:
        fake_mega.error_bodies["validate_email"] = [(200, {"code": captcha, "msg": "x"})]


def _idents(fake_mega: FakeMega, endpoint: str) -> list[str]:
    return [headers["x-key-ident"] for headers in fake_mega.headers.get(endpoint, [])]


def _exchanges(fake_mega: FakeMega) -> int:
    return sum(1 for endpoint, _ in fake_mega.region_calls if endpoint == "exchange")


def _logins_counted(cache: SessionCache) -> int:
    return len(cache.recent_logins(const.LOGIN_BUDGET_WINDOW_SECONDS, "eu"))


@pytest.mark.parametrize("where", ["login", "check"])
async def test_a_captcha_answer_is_sent_under_the_challenge_key_identity(
    fake_mega: FakeMega, cache: SessionCache, where: str
) -> None:
    """The captcha fetch (an encrypted ``{}``), the answer's account check and its login
    go under the challenged login's key identity, as the app sends them: no new key
    exchange, no token headers, the app's answer fields."""
    _captcha_challenged(fake_mega, where)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError) as exc:
                await api.async_login()
            assert set(_pending_logins(cache)) == {"eu"}
            exchanges = _exchanges(fake_mega)
            fake_mega.login_code = 0
            await api.async_login(captcha_id=exc.value.captcha_id, captcha_answer="WXYZ")
    assert _exchanges(fake_mega) == exchanges
    ident = _idents(fake_mega, "validate_email")[0]
    assert _idents(fake_mega, "captcha") == [ident]
    assert _idents(fake_mega, "validate_email") == [ident, ident]
    assert _idents(fake_mega, "login")[-1] == ident
    assert fake_mega.captcha_bodies == [{}]
    assert "x-auth-token" not in fake_mega.headers["captcha"][0]
    answer, headers = _logins(fake_mega)[-1]
    assert "x-auth-token" not in headers
    assert set(answer) == _CAPTCHA_ANSWER_FIELDS
    assert (answer["captcha_id"], answer["answer"], answer["verify_code"]) == (
        "cap-123",
        "WXYZ",
        "",
    )
    assert cache.cloud_session("eu")["key_ident"] == ident
    assert _pending_logins(cache) == {}


async def test_a_wrong_captcha_answer_fetches_a_new_picture_under_the_same_identity(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """100033 raises the challenge again with a new picture, fetched under the same key
    identity, and the next answer goes under it too."""
    _captcha_challenged(fake_mega, "login")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            exchanges = _exchanges(fake_mega)
            fake_mega.login_code = int(const.CloudCode.LOGIN_CAPTCHA_ERROR)
            fake_mega.captcha = {"captcha_id": "cap-456", "item": "d29ybGQ="}
            with pytest.raises(LoginChallengeError) as exc:
                await api.async_login(captcha_id="cap-123", captcha_answer="NOPE")
            fake_mega.login_code = 0
            await api.async_login(captcha_id=exc.value.captcha_id, captcha_answer="WXYZ")
    challenge = exc.value
    assert (challenge.kind, challenge.code, challenge.region) == ("captcha", 100033, "eu")
    assert (challenge.captcha_id, challenge.captcha_image) == (
        "cap-456",
        "data:image/png;base64,d29ybGQ=",
    )
    ident = _idents(fake_mega, "login")[0]
    assert _idents(fake_mega, "login") == [ident] * 3
    assert _idents(fake_mega, "captcha") == [ident] * 2
    assert _exchanges(fake_mega) == exchanges
    assert [body["answer"] for body, _headers in _logins(fake_mega)] == ["", "NOPE", "WXYZ"]
    assert cache.cloud_session("eu")["auth_token"] == FAKE_AUTH_TOKEN


@pytest.mark.parametrize("gone", ["lapsed", "forgotten"])
async def test_a_captcha_answer_without_a_kept_challenge_is_a_new_login(
    fake_mega: FakeMega, cache: SessionCache, gone: str, caplog: pytest.LogCaptureFixture
) -> None:
    _captcha_challenged(fake_mega, "login")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            if gone == "lapsed":
                _pending_logins(cache)["eu"]["expires_at"] = time.time() - 1
            else:
                cache.section("cloud")["pending_logins"].clear()
            fake_mega.login_code = 0
            with caplog.at_level(logging.INFO, logger="eufy_home_security.cloud.api"):
                await api.async_login(captcha_id="cap-123", captcha_answer="WXYZ")
    (_first, first_headers), (answer, headers) = _logins(fake_mega)
    assert headers["x-key-ident"] != first_headers["x-key-ident"]
    assert (answer["captcha_id"], answer["answer"]) == ("cap-123", "WXYZ")
    assert "eu has no captcha challenge kept; answering with a new login" in caplog.text


async def test_a_kept_captcha_challenge_survives_a_new_instance(fake_mega: FakeMega) -> None:
    """A config flow answers on a new instance: the challenge's identity comes from the store."""
    store = MemoryStore()
    _captcha_challenged(fake_mega, "login")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            cache = SessionCache(store, SYNTHETIC.email)
            await cache.async_load()
            with pytest.raises(LoginChallengeError):
                await _api(session, cache).async_login()
            await cache.async_save()

            reloaded = SessionCache(store, SYNTHETIC.email)
            await reloaded.async_load()
            fake_mega.login_code = 0
            await _api(session, reloaded).async_login(captcha_id="cap-123", captcha_answer="WXYZ")
    assert _idents(fake_mega, "login")[1] == _idents(fake_mega, "login")[0]
    assert reloaded.cloud_session("eu")["auth_token"] == FAKE_AUTH_TOKEN


def _rekey_once(fake_mega: FakeMega, endpoint: str) -> None:
    """Make ``endpoint``'s next answer the gateway's lapsed-key answer (HTTP 463)."""
    rekey = int(const.CloudCode.NEED_NEGOTIATE_KEY)
    fake_mega.error_bodies.setdefault(endpoint, []).append((463, {"code": rekey, "msg": "x"}))


@pytest.mark.parametrize("where", ["validate_email", "login"])
async def test_a_rekey_answer_to_a_captcha_answer_sends_it_again_under_a_new_identity(
    fake_mega: FakeMega, cache: SessionCache, where: str
) -> None:
    """The gateway no longer knows the challenge's identity: one key exchange, then the
    same answer (account check and login) under the new identity, counted once in the
    budget; the kept identity is dropped and the session stored under the new one."""
    _captcha_challenged(fake_mega, "login")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            exchanges, counted = _exchanges(fake_mega), _logins_counted(cache)
            fake_mega.login_code = 0
            _rekey_once(fake_mega, where)
            await api.async_login(captcha_id="cap-123", captcha_answer="WXYZ")
    first = _idents(fake_mega, "login")[0]
    fresh = _idents(fake_mega, "login")[-1]
    assert fresh != first
    assert _idents(fake_mega, "validate_email") == [first, first, fresh]
    assert (_exchanges(fake_mega), _logins_counted(cache)) == (exchanges + 1, counted + 1)
    answer, _headers = _logins(fake_mega)[-1]
    assert (answer["captcha_id"], answer["answer"]) == ("cap-123", "WXYZ")
    assert cache.cloud_session("eu")["key_ident"] == fresh
    assert _pending_logins(cache) == {}


async def test_a_rekey_answer_to_a_plain_login_keeps_a_pending_code_login(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """Only a captcha answer's kept identity is dropped on a re-key answer: a plain
    login's re-key leaves the scope's pending code login for the code answer."""
    cache.set_password(SYNTHETIC.password)
    fake_mega.two_step = {"eu"}
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            kept = dict(_pending_logins(cache)["eu"])
            _rekey_once(fake_mega, "validate_email")
            fake_mega.error_bodies["validate_email"].append((503, {}))
            with pytest.raises(CommunicationError):
                await api.async_login()
    assert _pending_logins(cache)["eu"]["key_ident"] == kept["key_ident"]


async def test_a_resent_captcha_answer_the_cloud_refuses_raises_a_new_picture(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """The resend's 100033 is a wrong answer: the challenge again, with a new picture
    fetched under the new identity, which is kept for the next answer."""
    _captcha_challenged(fake_mega, "login")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            fake_mega.login_code = int(const.CloudCode.LOGIN_CAPTCHA_ERROR)
            fake_mega.captcha = {"captcha_id": "cap-456", "item": "d29ybGQ="}
            _rekey_once(fake_mega, "validate_email")
            with pytest.raises(LoginChallengeError) as exc:
                await api.async_login(captcha_id="cap-123", captcha_answer="WXYZ")
            assert api._challenge_region == "eu"
    assert (exc.value.kind, exc.value.code, exc.value.captcha_id) == ("captcha", 100033, "cap-456")
    first, fresh = _idents(fake_mega, "captcha")
    assert fresh != first
    assert _idents(fake_mega, "login")[-1] == fresh
    assert _pending_logins(cache)["eu"]["key_ident"] == fresh


@pytest.mark.parametrize(
    ("answering", "second"),
    [
        (False, "validate_email"),
        (False, "login"),
        (True, "validate_email"),
        (True, "login"),
        # A plain login's first exchange (the country lookup's) would take this refusal.
        (True, "exchange"),
    ],
)
async def test_a_second_rekey_answer_to_a_login_raises_key_exchange_refused(
    fake_mega: FakeMega, cache: SessionCache, second: str, answering: bool
) -> None:
    """A re-key answer to the resent login, or to its key exchange, is the public
    refusal; the cached password stays and a kept captcha identity is dropped."""
    cache.set_password(SYNTHETIC.password)
    captcha_id, captcha_answer = ("cap-123", "WXYZ") if answering else (None, None)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            if answering:
                _captcha_challenged(fake_mega, "login")
                with pytest.raises(LoginChallengeError):
                    await api.async_login()
                fake_mega.login_code = 0
            exchanges = _exchanges(fake_mega)
            _rekey_once(fake_mega, "validate_email")
            _rekey_once(fake_mega, second)
            with pytest.raises(KeyExchangeRefusedError) as exc:
                await api.async_login(captcha_id=captcha_id, captcha_answer=captcha_answer)
    assert (exc.value.code, exc.value.status) == (int(const.CloudCode.NEED_NEGOTIATE_KEY), 463)
    # The re-key's exchange (a plain login also the country lookup's and its own).
    assert _exchanges(fake_mega) == exchanges + (1 if answering else 3)
    assert cache.password == SYNTHETIC.password
    assert _pending_logins(cache) == {}


async def test_a_refused_password_on_a_captcha_answer_keeps_the_challenge_identity(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """Only a re-key answer drops the kept identity: after a wrong password the next
    answer still goes under the identity the captcha was fetched under."""
    fake_mega.account_password = SYNTHETIC.password
    _captcha_challenged(fake_mega, "login")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            fake_mega.login_code = 0
            with pytest.raises(AuthenticationError):
                await api.async_reauthenticate(
                    "not-the-password", captcha_id="cap-123", captcha_answer="WXYZ"
                )
            assert set(_pending_logins(cache)) == {"eu"}
            await api.async_reauthenticate(
                SYNTHETIC.password, captcha_id="cap-123", captcha_answer="WXYZ"
            )
    assert _idents(fake_mega, "login") == [_idents(fake_mega, "login")[0]] * 3


async def test_a_captcha_answer_goes_to_the_scope_of_the_kept_identity(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """The kept identity belongs to the scope that asked (here ``us``): the answer's
    account check and login go to that scope's hosts and its session is stored there."""
    _captcha_challenged(fake_mega, "login")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = EufyCloudApi(session, cache, SYNTHETIC.email, SYNTHETIC.password, region="us")
            with pytest.raises(LoginChallengeError) as exc:
                await api.async_login()
            assert set(_pending_logins(cache)) == {"us"}
            fake_mega.login_code = 0
            await api.async_login(captcha_id=exc.value.captcha_id, captcha_answer="WXYZ")
    ident = _idents(fake_mega, "login")[0]
    assert _idents(fake_mega, "login") == [ident, ident]
    assert exc.value.region == "us"
    sent = [(name, region) for name, region in fake_mega.region_calls if name != "exchange"]
    assert {region for _name, region in sent} == {"us"}
    assert cache.cloud_session("us")["key_ident"] == ident
    assert "eu" not in (cache.section("cloud").get("sessions") or {})


async def test_a_plain_login_after_a_captcha_challenge_makes_a_new_key_exchange(
    fake_mega: FakeMega, cache: SessionCache, caplog: pytest.LogCaptureFixture
) -> None:
    """Only a captcha answer goes under the kept identity: a plain login (the first step
    sent again) makes its own key exchange, and its success clears the kept entry."""
    _captcha_challenged(fake_mega, "login")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            exchanges = _exchanges(fake_mega)
            fake_mega.login_code = 0
            with caplog.at_level(logging.INFO, logger="eufy_home_security.cloud.api"):
                await api.async_login()
    first, second = _idents(fake_mega, "login")
    assert second != first
    assert _exchanges(fake_mega) == exchanges + 1
    assert "answering the captcha" not in caplog.text
    assert _pending_logins(cache) == {}


def test_a_kept_captcha_challenge_lapses_at_its_expiry(
    cache: SessionCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 1_000_000.0
    monkeypatch.setattr(time, "time", lambda: now)
    entry: dict[str, Any] = {
        "kind": "captcha",
        "key_ident": "kid",
        "shared_key": "00" * 32,
        "expires_at": now + 1,
    }
    cache.section("cloud")["pending_logins"] = {"eu": entry}
    api = EufyCloudApi(cast(Any, None), cache, SYNTHETIC.email, SYNTHETIC.password)
    kept = api._kept_captcha("eu")
    assert kept is not None
    assert (kept.key_ident, kept.shared_key, kept.auth_token, kept.region) == (
        "kid",
        "00" * 32,
        None,
        "eu",
    )
    assert api._pending_login("eu") is None  # no code's pending login
    entry["expires_at"] = now
    assert api._kept_captcha("eu") is None
    for broken in ({"key_ident": ""}, {"shared_key": None}, {"expires_at": "soon"}):
        cache.section("cloud")["pending_logins"] = {
            "eu": {**entry, "expires_at": now + 1, **broken}
        }
        assert api._kept_captcha("eu") is None


async def test_a_new_captcha_is_fetched_under_the_kept_identity_without_a_login(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """A new picture for the pending challenge, as tapping the image in the app fetches
    one: no login, no account check, nothing counted; the answer goes under the same
    identity."""
    _captcha_challenged(fake_mega, "login")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            exchanges = _exchanges(fake_mega)
            counted, checks = _logins_counted(cache), len(_idents(fake_mega, "validate_email"))
            fake_mega.captcha = {"captcha_id": "cap-456", "item": "d29ybGQ="}
            new = await api.async_new_captcha()
            assert (fake_mega.login_calls, _logins_counted(cache)) == (1, counted)
            assert len(_idents(fake_mega, "validate_email")) == checks
            fake_mega.login_code = 0
            await api.async_login(captcha_id=new.captcha_id, captcha_answer="WXYZ")
    assert new == LoginCaptcha(
        captcha_id="cap-456", captcha_image="data:image/png;base64,d29ybGQ=", region="eu"
    )
    ident = _idents(fake_mega, "login")[0]
    assert _idents(fake_mega, "captcha") == [ident, ident]
    assert fake_mega.captcha_bodies == [{}, {}]
    assert _idents(fake_mega, "login")[-1] == ident
    assert _exchanges(fake_mega) == exchanges


async def test_the_debug_log_carries_no_captcha_picture_and_no_captcha_id(
    fake_mega: FakeMega, cache: SessionCache, caplog: pytest.LogCaptureFixture
) -> None:
    """The challenge's fetch, a new picture and the answer, each through the client's
    calls at DEBUG: a fetch's answer shows its picture as a length only, and no line
    shows a captcha id."""
    first_picture, second_picture = "iVBORw0KGgo" + "A" * 240, "iVBORw0KGgo" + "B" * 120
    fake_mega.captcha = {"captcha_id": "cap-first-7", "item": first_picture}
    _captcha_challenged(fake_mega, "login")
    caplog.set_level(logging.DEBUG, logger="eufy_home_security")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError) as exc:
                await api.async_login()
            fake_mega.captcha = {"captcha_id": "cap-second-8", "item": second_picture}
            new = await api.async_new_captcha()
            fake_mega.login_code = 0
            await api.async_login(captcha_id=new.captcha_id, captcha_answer="WXYZ")
    assert (exc.value.captcha_id, new.captcha_id) == ("cap-first-7", "cap-second-8")
    logged = "\n".join(r.getMessage() for r in caplog.records)
    for secret in ("cap-first-7", "cap-second-8", "iVBORw0KGgo", "AAAA", "BBBB", "WXYZ"):
        assert secret not in logged
    shapes = [r.getMessage() for r in caplog.records if const.CAPTCHA_PATH in r.getMessage()]
    assert [line for line in shapes if "<image" in line] == [
        line for line in shapes if line.startswith("←")
    ]
    assert f"<image {len(first_picture)} chars>" in logged
    assert f"<image {len(second_picture)} chars>" in logged


async def test_a_captcha_picture_is_logged_as_its_length_with_secret_logging_on(
    cache: SessionCache, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.cloud.api")
    parsed = {"code": 0, "data": {"captcha_id": "cap-1", "item": "iVBORw0KGgoAAAA"}}
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        set_secret_logging(True)
        try:
            api._accepted_data(parsed, 0, const.CAPTCHA_PATH, _Identity("k", "s"), time.monotonic())
        finally:
            set_secret_logging(False)
    assert "iVBORw0KGgo" not in caplog.text
    assert '"item": "<image 15 chars>"' in caplog.text


@pytest.mark.parametrize("data", [{"captcha_id": "cap-123"}, None], ids=["no-picture", "no-data"])
async def test_a_captcha_answer_without_a_picture_is_logged_and_still_raises_the_challenge(
    fake_mega: FakeMega,
    cache: SessionCache,
    caplog: pytest.LogCaptureFixture,
    data: dict[str, str] | None,
) -> None:
    fake_mega.captcha = cast(Any, data)
    _captcha_challenged(fake_mega, "login")
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.cloud.api")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(LoginChallengeError) as exc:
                await _api(session, cache).async_login()
    assert exc.value.captcha_image == "data:image/png;base64,"
    assert f"← {const.CAPTCHA_PATH} HTTP 200 code 0" in caplog.text


async def test_a_new_captcha_after_a_rekey_answer_is_fetched_under_a_new_identity(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """The gateway no longer knows the kept identity: one key exchange and the fetch
    again, as the app re-keys and resends; still no login, and the answer goes under the
    identity that fetched the picture."""
    _captcha_challenged(fake_mega, "login")
    rekey = int(const.CloudCode.NEED_NEGOTIATE_KEY)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            exchanges = _exchanges(fake_mega)
            fake_mega.error_bodies["captcha"] = [(463, {"code": rekey, "msg": "x"})]
            new = await api.async_new_captcha()
            assert (fake_mega.login_calls, _exchanges(fake_mega)) == (1, exchanges + 1)
            fake_mega.login_code = 0
            await api.async_login(captcha_id=new.captcha_id, captcha_answer="WXYZ")
    first, refused, fetched = _idents(fake_mega, "captcha")
    assert (refused, fetched != first) == (first, True)
    assert _idents(fake_mega, "login") == [first, fetched]


async def test_a_new_captcha_goes_to_the_scope_an_answer_goes_to(
    fake_mega: FakeMega, cache: SessionCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[str | None] = []

    def scope(self: EufyCloudApi, login_id: str | None) -> str:
        asked.append(login_id)
        return "us"

    monkeypatch.setattr(EufyCloudApi, "_challenge_scope", scope)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            new = await _api(session, cache).async_new_captcha(login_id="lid-7")
    assert (asked, new.region) == (["lid-7"], "us")
    assert set(_pending_logins(cache)) == {"us"}
    assert [region for name, region in fake_mega.region_calls if name == "captcha"] == ["us"]


async def test_a_new_captcha_without_a_kept_challenge_keeps_a_new_identity(
    fake_mega: FakeMega, cache: SessionCache, caplog: pytest.LogCaptureFixture
) -> None:
    """Nothing kept (lapsed, forgotten or never raised): one key exchange and the fetch,
    no login; the answer goes under the identity that fetched the picture."""
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with caplog.at_level(logging.INFO, logger="eufy_home_security.cloud.api"):
                new = await api.async_new_captcha()
            assert _exchanges(fake_mega) == 1
            assert (fake_mega.login_calls, _logins_counted(cache)) == (0, 0)
            assert set(_pending_logins(cache)) == {"eu"}
            await api.async_login(captcha_id=new.captcha_id, captcha_answer="WXYZ")
    assert (new.captcha_id, new.region) == ("cap-123", "eu")
    assert "eu has no captcha challenge kept; fetching a captcha under a new key" in caplog.text
    ident = _idents(fake_mega, "captcha")[0]
    assert _idents(fake_mega, "validate_email") == [ident]
    assert _idents(fake_mega, "login") == [ident]


async def test_a_second_rekey_answer_to_a_new_captcha_raises_the_public_refusal(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """One re-key and one fetch again; a second re-key answer is the public
    :class:`KeyExchangeRefusedError`, as for any request, and no login is sent."""
    _captcha_challenged(fake_mega, "login")
    rekey = (463, {"code": int(const.CloudCode.NEED_NEGOTIATE_KEY), "msg": "x"})
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            exchanges = _exchanges(fake_mega)
            fake_mega.error_bodies["captcha"] = [rekey, rekey]
            with pytest.raises(KeyExchangeRefusedError) as exc:
                await api.async_new_captcha()
    assert (exc.value.code, exc.value.status) == (rekey[1]["code"], 463)
    assert len(_idents(fake_mega, "captcha")) == 3
    assert (fake_mega.login_calls, _exchanges(fake_mega)) == (1, exchanges + 1)


async def test_a_failed_captcha_fetch_keeps_the_challenge_identity(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """The challenged login's identity is kept before its picture is fetched: when that
    fetch fails, a new picture still comes under it, with no key exchange."""
    _captcha_challenged(fake_mega, "login")
    fake_mega.code_once["captcha"] = 26502
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(CloudApiError):
                await api.async_login()
            exchanges = _exchanges(fake_mega)
            await api.async_new_captcha()
    challenged = _idents(fake_mega, "login")[0]
    assert _idents(fake_mega, "captcha") == [challenged, challenged]
    assert _exchanges(fake_mega) == exchanges


async def test_a_new_captcha_is_refused_while_a_code_is_pending(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """A scope that waits for its e-mailed code gets no captcha: the code challenge is
    raised again, nothing is sent, and the code answer still goes inside the pending
    login."""
    fake_mega.two_step = {"eu"}
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            pending = dict(_pending_logins(cache)["eu"])
            exchanges = _exchanges(fake_mega)
            with pytest.raises(LoginChallengeError) as exc:
                await api.async_new_captcha(login_id="lid-7")
            assert _pending_logins(cache)["eu"] == pending
            await api.async_login(verify_code="123456")
    challenge = exc.value
    assert (challenge.kind, challenge.region, challenge.login_id) == ("verify_code", "eu", "lid-7")
    assert not challenge.code_requested
    assert fake_mega.captcha_bodies == []
    assert _exchanges(fake_mega) == exchanges
    first, answer = _idents(fake_mega, "login")
    assert answer == first
    assert cache.cloud_session("eu")["auth_token"] == FAKE_AUTH_TOKEN


async def test_a_new_captcha_waits_for_an_answer_in_flight(
    fake_mega: FakeMega, cache: SessionCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A new picture asked for while an answer is on its way waits for that answer: it
    reads the store as the answer leaves it (its success cleared the kept identity, so
    the fetch makes a new key exchange)."""
    _captcha_challenged(fake_mega, "login")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            fake_mega.login_code = 0
            check, entered, release = api._check_account, asyncio.Event(), asyncio.Event()

            async def held_check(*args: Any, **kwargs: Any) -> bool:
                entered.set()
                await release.wait()
                return await check(*args, **kwargs)

            monkeypatch.setattr(api, "_check_account", held_check)
            answer = asyncio.create_task(
                api.async_login(captcha_id="cap-123", captcha_answer="WXYZ")
            )
            await entered.wait()
            picture = asyncio.create_task(api.async_new_captcha())
            for _ in range(3):
                await asyncio.sleep(0)
            assert not picture.done()
            release.set()
            await answer
            await picture
    answered = _idents(fake_mega, "login")[-1]
    assert _idents(fake_mega, "captcha")[-1] != answered
    assert set(_pending_logins(cache)) == {"eu"}


async def test_a_captcha_answer_never_goes_inside_a_code_pending_login(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """A code's pending login (its token) is not a captcha challenge: the captcha answer
    is a new login."""
    fake_mega.two_step = {"eu"}
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            fake_mega.two_step = set()
            await api.async_login(captcha_id="cap-123", captcha_answer="WXYZ")
    (_first, first_headers), (answer, headers) = _logins(fake_mega)
    assert headers["x-key-ident"] != first_headers["x-key-ident"]
    assert "x-auth-token" not in headers
    assert (answer["captcha_id"], answer["answer"], answer["verify_code"]) == (
        "cap-123",
        "WXYZ",
        "",
    )


@pytest.mark.parametrize(
    "failure", [(401, {"code": 401, "msg": "expired"}), (200, {"code": 26502, "msg": "error"})]
)
async def test_a_failed_code_request_still_raises_the_challenge(
    fake_mega: FakeMega, cache: SessionCache, failure: tuple[int, dict[str, Any]]
) -> None:
    """The pending login stays answerable when asking for the code fails."""
    fake_mega.two_step = {"eu"}
    fake_mega.error_bodies["sendmsg"] = [failure]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(LoginChallengeError) as exc:
                await _api(session, cache).async_login()
    assert (exc.value.kind, exc.value.region) == ("verify_code", "eu")
    assert not exc.value.code_requested
    assert len(fake_mega.code_requests) == 1


async def test_captcha_challenge_fetches_an_image(fake_mega: FakeMega, cache: SessionCache) -> None:
    fake_mega.login_code = int(const.CloudCode.LOGIN_NEED_CAPTCHA)
    fake_mega.login_extra = {"login_id": "lid-7"}
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(LoginChallengeError) as exc:
                await _api(session, cache).async_login()
    assert exc.value.kind == "captcha"
    assert exc.value.captcha_id == "cap-123"
    assert exc.value.captcha_image.startswith("data:image/png;base64,")
    assert exc.value.login_id == "lid-7"


async def test_answering_a_challenge_sends_the_answer(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            await _api(session, cache).async_login(
                captcha_id="cap-123", captcha_answer="WXYZ", login_id="lid-7"
            )
    login = next(payload for name, payload in fake_mega.calls if name == "login")
    assert login["captcha_id"] == "cap-123"
    assert login["answer"] == "WXYZ"
    assert login["login_id"] == "lid-7"  # carried from the challenge into the answer


async def test_bad_credentials_raise_authentication_error(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.login_code = int(const.CloudCode.EMAIL_OR_PASSWORD_ERROR)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(AuthenticationError):
                await _api(session, cache).async_login()


@pytest.mark.parametrize(
    ("code", "hours"),
    [
        (const.CloudCode.MAX_LOGIN_LIMIT, 2),
        (const.CloudCode.PASSWORD_ERROR_MUCH, 24),
        (const.CloudCode.PASSWORD_ERROR_5, 24),
        (const.CloudCode.VERIFY_CODE_MAX, 24),
    ],
)
async def test_login_throttle_holds_off_logins_across_instances(
    fake_mega: FakeMega, code: int, hours: int
) -> None:
    store = MemoryStore()
    fake_mega.login_code = int(code)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            cache = SessionCache(store, SYNTHETIC.email)
            with pytest.raises(LoginLimitedError) as caught:
                await _api(session, cache).async_login()
            assert caught.value.code == code
            assert caught.value.retry_after == pytest.approx(hours * 3600, abs=5)

            fake_mega.login_code = 0  # the block is lifted server-side: still not asked
            restarted = SessionCache(store, SYNTHETIC.email)
            await restarted.async_load()
            with pytest.raises(LoginLimitedError):
                await _api(session, restarted).async_login()
    assert fake_mega.login_calls == 1


@pytest.mark.parametrize(
    "code", [const.CloudCode.API_REQUEST_LIMIT, const.CloudCode.REQUEST_TOO_FAST]
)
async def test_request_throttle_holds_off_every_cloud_call(
    fake_mega: FakeMega, cache: SessionCache, code: int
) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            fake_mega.code_once["devices"] = int(code)
            with pytest.raises(RateLimitedError) as caught:
                await api.async_get_devices(refresh=True)
            assert not isinstance(caught.value, LoginLimitedError)
            assert caught.value.retry_after == pytest.approx(3600, abs=5)
            assert (caught.value.origin, caught.value.scope) == ("cloud", None)
            sent = len(mock.requests)
            with pytest.raises(RateLimitedError) as local:
                await api.async_register_push_token("token")
            assert (local.value.origin, local.value.scope) == ("hold_off", None)
            with pytest.raises(RateLimitedError):
                await api.async_login(force=True)
            assert len(mock.requests) == sent  # refused locally: nothing reached the cloud


async def test_login_hold_off_leaves_a_valid_session_working(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            cache.hold_off("login", 3600)
            assert await api.async_get_devices(refresh=True) == []


async def test_an_expired_hold_off_lets_calls_through(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            cache.hold_off("requests", 3600)
            with pytest.raises(RateLimitedError):
                await api.async_get_devices(refresh=True)
            cache.section("throttle")["requests"] = time.time() - 1
            assert await api.async_get_devices(refresh=True) == []


@pytest.mark.parametrize(
    ("headers", "expected"),
    [({}, 3600), ({"Retry-After": "7200"}, 7200), ({"Retry-After": "60"}, 3600)],
)
async def test_http_429_is_a_request_throttle(
    fake_mega: FakeMega, cache: SessionCache, headers: dict[str, str], expected: int
) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            fake_mega.status_once["devices"] = (429, headers)
            with pytest.raises(RateLimitedError) as caught:
                await api.async_get_devices(refresh=True)
    assert caught.value.code == 429
    assert caught.value.retry_after == pytest.approx(expected, abs=5)


async def test_logins_are_capped_per_window(fake_mega: FakeMega, cache: SessionCache) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            for _ in range(const.LOGIN_BUDGET):
                await api.async_login(force=True)
            with pytest.raises(LoginLimitedError) as caught:
                await api.async_login(force=True)
    assert fake_mega.login_calls == const.LOGIN_BUDGET
    assert caught.value.code == 0
    assert caught.value.retry_after == pytest.approx(const.LOGIN_BUDGET_WINDOW_SECONDS, abs=5)


async def test_http_200_with_error_code_on_devices(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.code_once["devices"] = int(const.CloudCode.INPUT_PARAM_INVALID)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(CloudApiError) as exc:
                await api.async_get_devices()
    assert exc.value.code == int(const.CloudCode.INPUT_PARAM_INVALID)


def _device_fetches(fake_mega: FakeMega) -> int:
    return sum(1 for kind, _ in fake_mega.calls if kind == "devices")


async def test_device_list_is_cached_and_refresh_forces_a_fetch(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [
        {
            "device_sn": SYNTHETIC.station_sn,
            "device_name": "Home Base",
            "member": {
                "admin_user_id": SYNTHETIC.account_id,
                "member_user_id": SYNTHETIC.account_id,
            },
            "params": [{"param_type": 1101, "param_value": "87"}] * 50,  # the heavy snapshot
        }
    ]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            first = await api.async_get_devices()
            assert first[0].raw["params"]  # the live fetch keeps everything
            assert _device_fetches(fake_mega) == 1
            # A warm read comes from the cache — no second network call.
            again = await api.async_get_devices()
            assert _device_fetches(fake_mega) == 1
            assert [d.device_sn for d in again] == [d.device_sn for d in first]
            # refresh forces a fetch and rewrites the cache.
            await api.async_get_devices(refresh=True)
            assert _device_fetches(fake_mega) == 2
    stored = cache.cached_devices()
    assert stored
    assert "params" not in stored[0]  # the snapshot is not persisted
    assert stored[0]["member"]  # but device metadata is kept, incl. the owner relation
    assert again[0].has_member_relation  # a cache-loaded device still resolves its owner


async def test_refresh_falls_back_to_the_cache_when_the_cloud_is_unreachable(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_name": "Home Base"}]
            await api.async_login()
            fresh = await api.async_get_devices()

    with aioresponses() as mock:
        mock.post(
            _devices_url(fake_mega),
            exception=aiohttp.ClientConnectionError("no route"),
            repeat=True,
        )
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            cached = await api.async_get_devices(refresh=True)
    assert [d.device_sn for d in cached] == [d.device_sn for d in fresh]


async def test_refresh_during_a_hold_off_uses_the_cached_list(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            await api.async_get_devices(refresh=True)
            cache.hold_off("requests", 3600)
            devices = await api.async_get_devices(refresh=True)
    assert [d.device_sn for d in devices] == [SYNTHETIC.station_sn]


async def test_refresh_without_a_cache_propagates_the_outage(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    with aioresponses() as mock:
        mock.post(
            _devices_url(fake_mega),
            exception=aiohttp.ClientConnectionError("no route"),
            repeat=True,
        )
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(CommunicationError):
                await api.async_get_devices(refresh=True)


async def test_an_expired_token_triggers_a_single_relogin(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_get_devices()
            fake_mega.code_once["devices"] = int(const.CloudCode.SESSION_TIMEOUT)
            devices = await api.async_get_devices(refresh=True)
    assert [d.device_sn for d in devices] == [SYNTHETIC.station_sn]
    assert fake_mega.login_calls == 2  # initial + one automatic re-login


async def test_the_session_state_says_why_a_scope_needs_a_login(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """None stored, usable, past its expiry, and ended by the cloud before its expiry."""
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            states = [api.cloud_status().regions["eu"].session_state]
            await api.async_get_devices()
            states.append(api.cloud_status().regions["eu"].session_state)
            expires = cache.cloud_session("eu")["expires_at"]
            cache.cloud_session("eu")["expires_at"] = time.time() - 10
            states.append(_api(session, cache).cloud_status().regions["eu"].session_state)
            cache.cloud_session("eu")["expires_at"] = expires
            for _ in range(const.LOGIN_BUDGET - 1):  # the re-login meets the spent budget
                cache.note_login(const.LOGIN_BUDGET_WINDOW_SECONDS, "eu")
            fake_mega.code_once["devices"] = int(const.CloudCode.SESSION_TIMEOUT)
            await api.async_get_devices(refresh=True)  # falls back to the cached list
            states.append(api.cloud_status().regions["eu"].session_state)
    assert states == [
        SessionState.NONE,
        SessionState.USABLE,
        SessionState.EXPIRED,
        SessionState.ENDED,
    ]


_REKEY_ANSWERS = {
    # the gateway's answer once the key identity has lapsed (verified on hardware)
    "http-463-body-4404": (463, {"code": 4404, "msg": "get identity error"}),
    "http-463-no-code": (463, {}),
    "http-200-body-463": (200, {"code": 463, "msg": "error"}),
    "http-200-body-4404": (200, {"code": 4404, "msg": "error"}),
}


@pytest.mark.parametrize("answer", list(_REKEY_ANSWERS.values()), ids=list(_REKEY_ANSWERS))
async def test_a_rekey_answer_runs_a_key_exchange_and_keeps_the_token(
    fake_mega: FakeMega, cache: SessionCache, answer: tuple[int, dict[str, Any]]
) -> None:
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            old_ident = cache.cloud_session("eu")["key_ident"]
            fake_mega.error_bodies["devices"] = [answer]
            devices = await api.async_get_devices(refresh=True)
    assert [d.device_sn for d in devices] == [SYNTHETIC.station_sn]
    assert fake_mega.login_calls == 1  # a re-key is never a login
    cloud = cache.cloud_session("eu")
    assert cloud["key_ident"] != old_ident
    assert cloud["auth_token"] == FAKE_AUTH_TOKEN


async def test_a_second_rekey_refusal_raises_instead_of_serving_the_cached_list(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18}]
    refusal = (463, {"code": 4404, "msg": "get identity error"})
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            await api.async_get_devices(refresh=True)  # a cached list exists
            fake_mega.error_bodies["devices"] = [refusal, refusal]
            with pytest.raises(KeyExchangeRefusedError) as caught:
                await api.async_get_devices(refresh=True)
    assert (caught.value.code, caught.value.status) == (4404, 463)
    assert fake_mega.login_calls == 1
    assert not api.session_replaced


async def test_an_expired_answer_to_the_rekey_exchange_costs_one_login_and_no_second_exchange(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_get_devices()  # the session is in use
            exchanges = len(fake_mega._shared["mega"])
            fake_mega.error_bodies["devices"] = [(463, {"code": 4404, "msg": "get identity error"})]
            fake_mega.error_bodies["exchange"] = [(401, {"code": 401, "msg": "expired"})]
            devices = await api.async_get_devices(refresh=True)
    assert [d.device_sn for d in devices] == [SYNTHETIC.station_sn]
    assert fake_mega.login_calls == 2
    assert len(fake_mega._shared["mega"]) == exchanges + 1  # the login's own exchange only


async def test_other_non_200_answers_name_their_body_code(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            fake_mega.error_bodies["devices"] = [(503, {"code": 12345})]
            with pytest.raises(CommunicationError, match=r"HTTP 503 \(code 12345\)"):
                await api.async_get_devices(refresh=True)


async def test_concurrent_rekey_answers_share_one_key_exchange(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18}]
    fake_mega.latency = 0.01
    refusal = (463, {"code": 4404, "msg": "get identity error"})
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            fake_mega.error_bodies["devices"] = [refusal, refusal]
            exchanges = len(fake_mega._shared["mega"])
            await asyncio.gather(*(api.async_get_devices(refresh=True) for _ in range(2)))
    assert len(fake_mega._shared["mega"]) == exchanges + 1
    assert fake_mega.login_calls == 1


@pytest.mark.parametrize("answer", ["code 26084", "HTTP 401"])
async def test_a_replaced_session_latches_until_a_forced_login(
    fake_mega: FakeMega, answer: str
) -> None:
    store = MemoryStore()
    cache = SessionCache(store, SYNTHETIC.email)
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            await api.async_get_devices()  # a cached list must not hide the kick-out
            if answer == "HTTP 401":
                replaced = {"code": int(const.CloudCode.SESSION_REPLACED), "msg": "replaced"}
                fake_mega.error_bodies["devices"] = [(401, replaced)]
            else:
                fake_mega.code_once["devices"] = int(const.CloudCode.SESSION_REPLACED)
            with pytest.raises(SessionReplacedError):
                await api.async_get_devices(refresh=True)
            latched = api.session_replaced
            assert latched
            assert "auth_token" not in cache.cloud_session("eu")
            assert api.cloud_status().regions["eu"].session_state == SessionState.REPLACED
            assert cache.password == SYNTHETIC.password  # the credentials were never wrong

            # Nothing logs in again or reaches the cloud by itself, after a restart too.
            sent = len(fake_mega.calls)
            reloaded = SessionCache(store, SYNTHETIC.email)
            await reloaded.async_load()
            for client in (api, _api(session, reloaded)):
                with pytest.raises(SessionReplacedError):
                    await client.async_get_devices(refresh=True)
                with pytest.raises(SessionReplacedError):
                    await client.async_login()
            assert len(fake_mega.calls) == sent
            assert fake_mega.login_calls == 1

            await api.async_login(force=True)  # the user takes the session back
            taken_back = api.session_replaced
            devices = await api.async_get_devices(refresh=True)
            assert not taken_back
    assert [d.device_sn for d in devices] == [SYNTHETIC.station_sn]
    assert fake_mega.login_calls == 2


_FAILED_TAKE_OVERS = {
    "challenge": lambda mega: setattr(mega, "login_code", int(const.CloudCode.NEED_VERIFY_CODE)),
    "rejected": lambda mega: setattr(
        mega, "login_code", int(const.CloudCode.EMAIL_OR_PASSWORD_ERROR)
    ),
    "unreachable": lambda mega: mega.error_bodies.__setitem__("login", [(502, {})]),
}


@pytest.mark.parametrize("take_over", ["force", "reauthenticate"])
@pytest.mark.parametrize("fail", list(_FAILED_TAKE_OVERS.values()), ids=list(_FAILED_TAKE_OVERS))
async def test_a_failed_take_over_leaves_the_latch_set(
    fake_mega: FakeMega, take_over: str, fail: Callable[[FakeMega], None]
) -> None:
    store = MemoryStore()
    cache = SessionCache(store, SYNTHETIC.email)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            fake_mega.code_once["devices"] = int(const.CloudCode.SESSION_REPLACED)
            with pytest.raises(SessionReplacedError):
                await api.async_get_devices(refresh=True)
            fail(fake_mega)
            take_back = (
                api.async_login(force=True)
                if take_over == "force"
                else api.async_reauthenticate(SYNTHETIC.password, take_over=True)
            )
            with pytest.raises(EufySecurityError):
                await take_back
            reloaded = SessionCache(store, SYNTHETIC.email)
            await reloaded.async_load()
            assert api.session_replaced
            assert reloaded.replaced_at is not None  # persisted: a restart still refuses
            with pytest.raises(SessionReplacedError):
                await _api(session, reloaded).async_login()


@pytest.mark.parametrize(
    ("member", "want"),
    [
        ({"admin_user_id": FAKE_OWNER_ID}, (FAKE_OWNER_ID, UserIdSource.ADMIN)),
        ({"admin_user_id": ""}, (SYNTHETIC.account_id, UserIdSource.NO_ADMIN)),
    ],
    ids=["admin", "admin-empty"],
)
async def test_the_cipher_is_fetched_and_filed_under_the_user_id_the_app_picks(
    fake_mega: FakeMega,
    cache: SessionCache,
    caplog: pytest.LogCaptureFixture,
    member: dict[str, Any],
    want: tuple[str, UserIdSource],
) -> None:
    owner_id, origin = want
    entry: dict[str, Any] = {"device_sn": SYNTHETIC.station_sn, "device_type": 18}
    entry["member"] = {"member_user_id": SYNTHETIC.account_id, "member_type": 1, **member}
    fake_mega.devices = [entry]
    fake_mega.cipher_objects = [{"cipher_id": 40, "ecc_private_key": FAKE_ECC_KEY}]
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.cloud.api")
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            assert await api.async_get_station_owner_id(SYNTHETIC.station_sn) == owner_id
            assert await api.async_get_cipher_key(SYNTHETIC.station_sn, 40) == FAKE_ECC_KEY
    assert cache.station_account_id(SYNTHETIC.station_sn) == owner_id
    assert cache.cipher_key(SYNTHETIC.station_sn, 40) == FAKE_ECC_KEY
    cipher_body = next(payload for name, payload in fake_mega.calls if name == "ciphers")
    assert cipher_body["user_id"] == owner_id
    assert cipher_body["station_sn"] == SYNTHETIC.station_sn
    assert any(r.getMessage().endswith(f"({origin})") for r in caplog.records)


async def test_owner_id_for_an_unknown_station_is_an_error(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(CloudApiError):
                await api.async_get_station_owner_id(SYNTHETIC.station_sn)


@pytest.mark.parametrize(
    ("owner", "accepted"),
    [
        ("abc\x01def", False),  # a control character
        ("a" * 200, False),  # does not fit the char[128] account field
        ("a" * 128, False),  # no room for the NUL
        ("ö" * 10, False),  # not ASCII
        ("0123456789abcdefABCDEF0123456789", True),  # 32 alphanumerics: no 40-hex rule
        ("a" * 127, True),
    ],
)
async def test_an_owner_id_that_cannot_fit_a_command_is_refused_and_not_cached(
    fake_mega: FakeMega, cache: SessionCache, owner: str, accepted: bool
) -> None:
    fake_mega.devices = [
        {
            "device_sn": SYNTHETIC.station_sn,
            "device_type": 18,
            "member": {"admin_user_id": owner, "member_user_id": SYNTHETIC.account_id},
        }
    ]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            if accepted:
                assert await api.async_get_station_owner_id(SYNTHETIC.station_sn) == owner
            else:
                with pytest.raises(ProtocolError, match="not printable ASCII"):
                    await api.async_get_station_owner_id(SYNTHETIC.station_sn)
    assert cache.station_account_id(SYNTHETIC.station_sn) == (owner if accepted else None)


def test_the_owner_id_check_refuses_an_empty_id() -> None:
    # The device list cannot yield one: an empty admin id picks the account's own id, and
    # without an own id the lookup raises CloudApiError ("has no owner id") first.
    with pytest.raises(ProtocolError):
        _check_owner_id("", SYNTHETIC.station_sn)


OTHER_EMAIL = "other@example.com"


def _sent(mock: aioresponses) -> int:
    return sum(len(calls) for calls in mock.requests.values())


async def test_a_request_throttle_holds_off_every_account_sharing_the_install(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [
        {
            "device_sn": SYNTHETIC.station_sn,
            "device_type": 18,
            "member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id},
        }
    ]
    install = InstallState()
    other = SessionCache(MemoryStore(), OTHER_EMAIL)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            a = EufyCloudApi(
                session, cache, SYNTHETIC.email, SYNTHETIC.password, install=install, region="eu"
            )
            b = EufyCloudApi(
                session, other, OTHER_EMAIL, SYNTHETIC.password, install=install, region="eu"
            )
            await b.async_login()
            await b.async_get_station_owner_id(SYNTHETIC.station_sn)  # caches B's device list
            await a.async_login()
            fake_mega.code_once["devices"] = int(const.CloudCode.API_REQUEST_LIMIT)
            with pytest.raises(RateLimitedError):
                await a.async_get_devices(refresh=True)
            sent = _sent(mock)

            devices = await b.async_get_devices(refresh=True)  # falls back to B's cache
            assert [d.device_sn for d in devices] == [SYNTHETIC.station_sn]
            with pytest.raises(RateLimitedError) as caught:
                await b.async_get_cipher_key(SYNTHETIC.station_sn, refresh=True)
            assert caught.value.retry_after == pytest.approx(3600, abs=5)
            assert b.cloud_status().request_hold_off == pytest.approx(3600, abs=5)
            assert _sent(mock) == sent  # refused locally: nothing reached the cloud
            assert other.held_off_for("requests", longest=const.LOCKOUT_HOLD_OFF_SECONDS) is None

            # A restart: a new InstallState shares nothing, A's own store still holds off.
            restarted = EufyCloudApi(
                session, other, OTHER_EMAIL, SYNTHETIC.password, install=InstallState(), region="eu"
            )
            await restarted.async_get_devices(refresh=True)
            assert _sent(mock) > sent
    assert cache.held_off_for("requests", longest=const.LOCKOUT_HOLD_OFF_SECONDS) is not None


async def test_a_login_hold_off_is_not_shared_with_the_install(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    install = InstallState()
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            a = EufyCloudApi(
                session, cache, SYNTHETIC.email, SYNTHETIC.password, install=install, region="eu"
            )
            fake_mega.login_code = int(const.CloudCode.PASSWORD_ERROR_MUCH)
            with pytest.raises(LoginLimitedError):
                await a.async_login()
            fake_mega.login_code = 0
            other = SessionCache(MemoryStore(), OTHER_EMAIL)
            b = EufyCloudApi(
                session, other, OTHER_EMAIL, SYNTHETIC.password, install=install, region="eu"
            )
            await b.async_login()
    assert install.request_held_off_for() is None
    assert fake_mega.login_calls == 2


async def test_a_fetched_cipher_is_cached(fake_mega: FakeMega, cache: SessionCache) -> None:
    fake_mega.devices = [
        {
            "device_sn": SYNTHETIC.station_sn,
            "device_type": 18,
            "member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id},
        },
    ]
    fake_mega.cipher_objects = [{"cipher_id": 40, "ecc_private_key": FAKE_ECC_KEY}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            key = await api.async_get_cipher_key(SYNTHETIC.station_sn)
            assert key == FAKE_ECC_KEY
            # Cached: a second call makes no request.
            calls_before = len(fake_mega.calls)
            assert await api.async_get_cipher_key(SYNTHETIC.station_sn) == FAKE_ECC_KEY
            assert len(fake_mega.calls) == calls_before


async def test_the_cipher_fetch_runs_on_a_security_realm_identity(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """``get_ciphers`` needs an identity of the security realm, the session's token and
    ``gtoken``, and ``category``; that realm's key exchange the token and ``gtoken``
    without ``category`` (the fake refuses anything else)."""
    fake_mega.devices = [
        {"device_sn": SYNTHETIC.station_sn, "device_type": 18,
         "member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id}},
    ]  # fmt: skip
    fake_mega.cipher_objects = [{"cipher_id": 40, "ecc_private_key": FAKE_ECC_KEY}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            assert await api.async_get_cipher_key(SYNTHETIC.station_sn) == FAKE_ECC_KEY
    assert fake_mega.refused == []
    (headers,) = fake_mega.headers["ciphers"]
    assert headers["x-key-ident"] in fake_mega._shared[SECURITY_REALM]
    assert headers["x-key-ident"] not in fake_mega._shared[MEGA_REALM]
    assert (headers["category"], headers["gtoken"], headers["x-auth-token"]) == (
        const.CATEGORY,
        crypto.gtoken(SYNTHETIC.account_id),
        FAKE_AUTH_TOKEN,
    )


async def test_cipher_fetch_keeps_the_rsa_private_key(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """``private_key`` is what an RSA CONN_INIT needs; a cipher may carry it alone."""
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 31}]
    fake_mega.cipher_objects = [{"cipher_id": 40, "private_key": "UlNBLWtleQ=="}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            keys = await api.async_get_cipher_keys(SYNTHETIC.station_sn)
            calls_before = len(fake_mega.calls)
            cached = await api.async_get_cipher_keys(SYNTHETIC.station_sn)
            assert len(fake_mega.calls) == calls_before
            with pytest.raises(EmptyResponseError):
                await api.async_get_cipher_key(SYNTHETIC.station_sn)
    assert keys == cached == CipherKeys(None, "UlNBLWtleQ==")
    assert cache.rsa_cipher_key(SYNTHETIC.station_sn, 40) == "UlNBLWtleQ=="
    cache.drop_cipher_key(SYNTHETIC.station_sn, 40)
    assert cache.rsa_cipher_key(SYNTHETIC.station_sn, 40) is None


async def test_a_cipher_entry_is_read_as_the_cipher_table_reads_it(
    fake_mega: FakeMega, cache: SessionCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A blank key is no key (a :class:`CipherKeyMissingError`, not asked again within
    the back-off), and a ``cipher_id`` sent as text matches its number."""
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18}]
    fake_mega.cipher_objects = [{"cipher_id": 40, "ecc_private_key": "  ", "private_key": "\n"}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(EmptyResponseError, match="no private key") as blank:
                await api.async_get_cipher_keys(SYNTHETIC.station_sn)
            assert blank.value.device_sn == SYNTHETIC.station_sn
            assert isinstance(blank.value, CipherKeyMissingError)
            assert (blank.value.cipher_id, blank.value.retry_after) == (
                40,
                const.CIPHER_UNAVAILABLE_BACKOFF,
            )
            calls_before = len(fake_mega.calls)
            with pytest.raises(CipherKeyMissingError):
                await api.async_get_cipher_keys(SYNTHETIC.station_sn, refresh=True)
            assert len(fake_mega.calls) == calls_before
            monkeypatch.setattr(const, "CIPHER_UNAVAILABLE_BACKOFF", 0.0)
            fake_mega.cipher_objects = [{"cipher_id": "40", "ecc_private_key": f" {FAKE_ECC_KEY}"}]
            keys = await api.async_get_cipher_keys(SYNTHETIC.station_sn)
            (record,) = await api.async_list_ciphers(SYNTHETIC.station_sn, FAKE_OWNER_ID, [40])
    assert keys == CipherKeys(record.ecc_private_key, record.rsa_private_key)
    assert keys.ecc_private_key == FAKE_ECC_KEY
    assert cache.rsa_cipher_key(SYNTHETIC.station_sn, 40) is None


@pytest.mark.parametrize(
    ("member", "source"),
    [
        (
            {"member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id}},
            "member.admin_user_id",
        ),
        ({}, "own user id"),
    ],
)
async def test_empty_cipher_success_is_a_cipher_unavailable_error(
    fake_mega: FakeMega, cache: SessionCache, member: dict[str, Any], source: str
) -> None:
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18, **member}]
    fake_mega.cipher_objects = None  # code 0, no data
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(CipherUnavailableError) as info:
                await api.async_get_cipher_key(SYNTHETIC.station_sn, 98)
    err = info.value
    assert isinstance(err, EmptyResponseError)
    assert (err.code, err.cipher_id, err.owner_source) == (0, 98, source)
    assert err.retry_after == const.CIPHER_UNAVAILABLE_BACKOFF
    assert "cipher 98" in str(err)
    assert source in str(err)
    assert "belongs to the station owner" not in str(err)


async def test_an_empty_cipher_answer_is_not_asked_again_during_the_back_off(
    fake_mega: FakeMega, cache: SessionCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_mega.devices = [
        {
            "device_sn": SYNTHETIC.station_sn,
            "device_type": 18,
            "member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id},
        },
    ]
    fake_mega.cipher_objects = None

    def cipher_requests() -> list[list[int]]:
        return [payload["cipher_ids"] for name, payload in fake_mega.calls if name == "ciphers"]

    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(CipherUnavailableError):
                await api.async_get_cipher_key(SYNTHETIC.station_sn, 98)
            for refresh in (False, True):
                with pytest.raises(CipherUnavailableError) as info:
                    await api.async_get_cipher_key(SYNTHETIC.station_sn, 98, refresh=refresh)
                assert 0 < info.value.retry_after <= const.CIPHER_UNAVAILABLE_BACKOFF
                assert info.value.owner_source == "member.admin_user_id"
            assert cipher_requests() == [[98]]

            # Another cipher id of the same station is still asked.
            fake_mega.cipher_objects = [{"cipher_id": 40, "ecc_private_key": FAKE_ECC_KEY}]
            assert await api.async_get_cipher_key(SYNTHETIC.station_sn, 40) == FAKE_ECC_KEY
            assert cipher_requests() == [[98], [40]]

            # Once the back-off has passed, the id is asked again.
            monkeypatch.setattr(const, "CIPHER_UNAVAILABLE_BACKOFF", 0.0)
            fake_mega.cipher_objects = [{"cipher_id": 98, "ecc_private_key": FAKE_ECC_KEY}]
            assert await api.async_get_cipher_key(SYNTHETIC.station_sn, 98) == FAKE_ECC_KEY
            assert cipher_requests() == [[98], [40], [98]]


async def test_the_empty_cipher_back_off_ends_when_the_owner_changes(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """A key asked under a stale owner id is asked again once the owner id is refreshed."""
    station = {"device_sn": SYNTHETIC.station_sn, "device_type": 18}
    fake_mega.devices = [
        {
            **station,
            "member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id},
        }
    ]
    fake_mega.cipher_objects = None
    new_owner = "0123456789abcdef0123456789abcdef01234567"
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(CipherUnavailableError):
                await api.async_get_cipher_keys(SYNTHETIC.station_sn, 98)
            fake_mega.devices = [
                {
                    **station,
                    "member": {"admin_user_id": new_owner, "member_user_id": SYNTHETIC.account_id},
                }
            ]
            fake_mega.cipher_objects = [{"cipher_id": 98, "ecc_private_key": FAKE_ECC_KEY}]
            assert await api.async_get_station_owner_id(SYNTHETIC.station_sn, refresh=True) == (
                new_owner
            )
            keys = await api.async_get_cipher_keys(SYNTHETIC.station_sn, 98, refresh=True)
    assert keys.ecc_private_key == FAKE_ECC_KEY
    owners = [payload["user_id"] for name, payload in fake_mega.calls if name == "ciphers"]
    assert owners == [FAKE_OWNER_ID, new_owner]


async def test_cipher_refresh_honours_the_cooldown(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [
        {
            "device_sn": SYNTHETIC.station_sn,
            "device_type": 18,
            "member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id},
        },
    ]
    fake_mega.cipher_objects = [{"cipher_id": 40, "ecc_private_key": FAKE_ECC_KEY}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            await api.async_get_cipher_key(SYNTHETIC.station_sn, refresh=True)
            # A second forced refresh immediately after is inside the cooldown: a local
            # refusal, not a eufy throttle.
            with pytest.raises(RefreshCooldownError) as caught:
                await api.async_get_cipher_key(SYNTHETIC.station_sn, refresh=True)
    assert caught.value.code == 0
    assert caught.value.retry_after is not None
    assert (caught.value.origin, caught.value.scope) == ("cooldown", None)
    assert caught.value.device_sn == SYNTHETIC.station_sn


async def test_register_push_token(fake_mega: FakeMega, cache: SessionCache) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            await api.async_register_push_token("fid:APA91btoken")
    push = next(payload for name, payload in fake_mega.calls if name == "push")
    assert push == {
        "token": "fid:APA91btoken",
        "is_notification_enable": True,
        "voip_token": "fid:APA91btoken",
    }


_STATION_OF_OWNER = {
    "device_sn": SYNTHETIC.station_sn,
    "device_type": 18,
    "member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id},
}


async def test_login_is_persisted_to_the_store(fake_mega: FakeMega) -> None:
    store = MemoryStore()
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            await _api(session, SessionCache(store, SYNTHETIC.email)).async_login()
    assert store.data is not None  # no explicit save: HA never unloads on shutdown
    assert store.data["cloud"]["sessions"]["eu"]["auth_token"] == FAKE_AUTH_TOKEN


async def test_concurrent_calls_on_a_cold_cache_share_one_login(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    async def slow_password() -> str:
        await asyncio.sleep(0.01)  # widen the window two logins would race through
        return SYNTHETIC.password

    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = EufyCloudApi(session, cache, SYNTHETIC.email, slow_password, region="eu")
            await asyncio.gather(api.async_get_devices(), api.async_register_push_token("tok"))
    assert fake_mega.login_calls == 1


@pytest.mark.parametrize("twice", [False, True])
async def test_http_401_without_the_takeover_code_logs_in_once_and_never_latches(
    fake_mega: FakeMega, cache: SessionCache, twice: bool
) -> None:
    """HTTP 401 with another body code is an unusable session: one re-login, then
    :class:`SessionRejectedError`; the session-replaced latch stays clear."""
    body = {"code": 401, "msg": "token: x, secret or user_id is empty"}
    fake_mega.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_get_devices()  # the session is in use
            fake_mega.error_bodies["devices"] = [(401, body)] * (2 if twice else 1)
            if twice:
                with pytest.raises(SessionRejectedError) as exc:
                    await api.async_get_devices(refresh=True)
                assert exc.value.code == 401
            else:
                await api.async_get_devices(refresh=True)
            replaced = api.session_replaced
    assert not replaced
    assert fake_mega.login_calls == 2
    assert cache.password == SYNTHETIC.password


async def test_concurrent_expiries_relogin_once(fake_mega: FakeMega, cache: SessionCache) -> None:
    """The second failing task must not drop the session the first just re-established."""
    fake_mega.latency = 0.01  # both calls are in flight when the token is refused …
    fake_mega.slow["push"] = 0.2  # … but push hears so only after the re-login finished
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_get_devices()  # the session is in use
            fake_mega.code_once = {"devices": 401, "push": 401}
            await asyncio.gather(
                api.async_get_devices(refresh=True), api.async_register_push_token("tok")
            )
    assert fake_mega.login_calls == 2  # initial + exactly one re-login


async def test_cipher_fetch_relogins_once_on_a_revoked_token(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [_STATION_OF_OWNER]
    fake_mega.cipher_objects = [{"cipher_id": 40, "ecc_private_key": FAKE_ECC_KEY}]
    fake_mega.code_once["ciphers"] = int(const.CloudCode.SESSION_TIMEOUT)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            assert await api.async_get_cipher_key(SYNTHETIC.station_sn) == FAKE_ECC_KEY
    assert fake_mega.login_calls == 2


async def test_credential_rejection_on_a_call_is_never_retried_with_a_login(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.code_once["devices"] = int(const.CloudCode.EMAIL_OR_PASSWORD_ERROR)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(AuthenticationError):
                await api.async_get_devices()
    assert fake_mega.login_calls == 1


async def test_rejected_login_behind_a_call_is_attempted_once(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.login_code = int(const.CloudCode.EMAIL_OR_PASSWORD_ERROR)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(AuthenticationError):
                await _api(session, cache).async_get_devices()
    assert fake_mega.login_calls == 1


@pytest.mark.parametrize(
    "body",
    [
        lambda shared: json.dumps({"code": "not-a-number"}),
        lambda shared: json.dumps({"code": None}),
        lambda shared: json.dumps({"code": 0, "data": crypto.body_encrypt("not json", shared)}),
        lambda shared: json.dumps({"code": 0, "data": 5}),
    ],
    ids=["code-text", "code-null", "data-not-json", "data-scalar"],
)
async def test_malformed_bodies_are_protocol_errors(
    fake_mega: FakeMega, cache: SessionCache, body: Callable[[str], str]
) -> None:
    fake_mega.devices = [_STATION_OF_OWNER]
    fake_mega.body_once["ciphers"] = body
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(ProtocolError):
                await api.async_get_cipher_key(SYNTHETIC.station_sn)


@pytest.mark.parametrize(
    ("body", "match"),
    [
        (lambda shared: "not json", "was not JSON"),
        (lambda shared: json.dumps([0]), "was not an object"),
        (lambda shared: past_the_bound({"code": 0, "data": []}), "was not JSON"),
    ],
    ids=["not-json", "not-an-object", "deep"],
)
async def test_an_unreadable_envelope_is_a_communication_error(
    fake_mega: FakeMega, cache: SessionCache, body: Callable[[str], str], match: str
) -> None:
    fake_mega.devices = [_STATION_OF_OWNER]
    fake_mega.body_once["devices"] = body
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(CommunicationError, match=match):
                await api.async_get_devices()


async def test_decrypted_data_nested_past_the_bound_is_a_protocol_error(
    cache: SessionCache,
) -> None:
    identity = _Identity(key_ident="k" * 32, shared_key="ab" * 32)
    data = crypto.body_encrypt(past_the_bound({"devices": []}), identity.shared_key)
    async with aiohttp.ClientSession() as session:
        with pytest.raises(ProtocolError, match="was not JSON"):
            _api(session, cache)._decode_data({"data": data}, identity)


@pytest.mark.parametrize(
    ("status", "body", "match"),
    [
        (200, {"code": 0, "data": {"domain": "x"}}, "was not JSON"),
        (500, {"code": 26050}, r"returned HTTP 500$"),
    ],
    ids=["answer", "error"],
)
async def test_a_plain_answer_nested_past_the_bound_is_a_communication_error(
    cache: SessionCache, status: int, body: dict[str, object], match: str
) -> None:
    host, path = const.mega_host("eu"), const.ESTIMATE_DOMAIN_PATH
    with aioresponses() as mock:
        mock.post(f"https://{host}{path}", status=status, body=past_the_bound(body))
        async with aiohttp.ClientSession() as session:
            with pytest.raises(CommunicationError, match=match):
                await _api(session, cache)._post_plain(host, path, {}, region="eu")


async def test_a_response_that_is_not_text_is_a_protocol_error(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [_STATION_OF_OWNER]
    with aioresponses() as mock:
        # Registered first, so it answers the first device list in place of the fake.
        mock.post(_devices_url(fake_mega), status=200, body=b"\xff\xfe")
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(ProtocolError, match="was not text"):
                await api.async_get_devices()


async def test_a_call_that_times_out_is_a_communication_error(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    houses = f"https://{const.cluster_host('house', 'eu')}{const.HOUSES_PATH}"
    with aioresponses() as mock:
        mock.post(houses, exception=TimeoutError())  # answers before the fake does
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(CommunicationError, match="failed"):
                await api.async_list_houses("eu")


async def test_a_login_success_without_data_is_an_empty_response_error(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.body_once["login"] = lambda shared: json.dumps({"code": 0})
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(EmptyResponseError, match="login returned no data") as caught:
                await _api(session, cache).async_login()
    assert caught.value.endpoint == const.LOGIN_PATH
    assert fake_mega.login_calls == 1
    assert cache.cloud_sessions() == {}


async def test_device_success_without_devices_keeps_the_cache(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [_STATION_OF_OWNER]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            await api.async_get_devices()
            fake_mega.data_override["devices"] = {"unexpected": True}
            with pytest.raises(ProtocolError):
                await api.async_get_devices(refresh=True)
    assert [d["device_sn"] for d in cache.cached_devices() or []] == [SYNTHETIC.station_sn]


async def test_owner_id_refresh_rereads_the_device_list_once_per_cooldown(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [_STATION_OF_OWNER]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            assert await api.async_get_station_owner_id(SYNTHETIC.station_sn) == FAKE_OWNER_ID
            fake_mega.devices = [
                {
                    **_STATION_OF_OWNER,
                    "member": {
                        "admin_user_id": "new-owner",
                        "member_user_id": SYNTHETIC.account_id,
                    },
                }
            ]
            owner = await api.async_get_station_owner_id(SYNTHETIC.station_sn, refresh=True)
            assert owner == "new-owner"
            fetches = _device_fetches(fake_mega)
            # A handshake loop asking again inside the cooldown gets the cache, no fetch.
            again = await api.async_get_station_owner_id(SYNTHETIC.station_sn, refresh=True)
            assert again == "new-owner"
            assert _device_fetches(fake_mega) == fetches


async def test_region_override_wins_over_a_cached_mega_domain(cache: SessionCache) -> None:
    fake_mega = FakeMega(region="eu")
    fake_mega.login_data["mega_domain"] = "mega-us-pr.eufy.com"  # disagrees with the override
    fake_mega.devices = [_STATION_OF_OWNER]
    fake_mega.cipher_objects = [{"cipher_id": 40, "ecc_private_key": FAKE_ECC_KEY}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = EufyCloudApi(session, cache, SYNTHETIC.email, SYNTHETIC.password, region="eu")
            await api.async_login()
            await api.async_get_devices(refresh=True)
            assert await api.async_get_cipher_key(SYNTHETIC.station_sn) == FAKE_ECC_KEY
    assert {region for _endpoint, region in fake_mega.region_calls} == {"eu"}


async def test_login_logs_the_auth_flow_with_secrets_only_when_enabled(
    fake_mega: FakeMega, caplog: pytest.LogCaptureFixture
) -> None:
    async def login() -> str:
        caplog.clear()
        with aioresponses() as mock:
            fake_mega.install(mock)
            async with aiohttp.ClientSession() as session:
                api = _api(session, SessionCache(MemoryStore(), SYNTHETIC.email))
                await api.async_login()
        return caplog.text

    with caplog.at_level(logging.DEBUG, logger="eufy_home_security"):
        text = await login()
        assert "logging in to the eufy cloud" in text
        assert const.LOGIN_PATH in text
        assert "shared_key" in text
        posts = [line for line in text.splitlines() if "→ POST" in line]
        exchanges = [line for line in posts if const.KEY_EXCHANGE_PATH in line]
        assert exchanges
        assert all('body={"client_public_key": ' in line for line in exchanges)
        assert FAKE_AUTH_TOKEN not in text
        assert SYNTHETIC.password not in text
        assert "login: password ***," in text  # no tail, no length: either leaks part of it
        set_secret_logging(True)
        try:
            text = await login()
        finally:
            set_secret_logging(False)
        assert f"auth_token {FAKE_AUTH_TOKEN}" in text
        assert f"password {SYNTHETIC.password}" in text


def test_identity_repr_hides_the_key_and_token() -> None:
    text = repr(_Identity(key_ident="k" * 32, shared_key="s" * 64, auth_token="tok-secret"))
    assert "s" * 64 not in text
    assert "tok-secret" not in text


# ── cloud status ─────────────────────────────────────────────────────────────


def _warm_session(cache: SessionCache, *, expires_in: float) -> None:
    cache.cloud_session("eu").update(
        {
            "auth_token": "old-token",
            "key_ident": "old-ident",
            "shared_key": "00" * 32,
            "expires_at": time.time() + expires_in,
        }
    )


@pytest.mark.parametrize(
    ("expires_in", "cached_password", "latched", "need"),
    [
        (7 * 86400, None, False, LoginNeed.NONE),
        (60, SYNTHETIC.password, False, LoginNeed.CACHED_PASSWORD),  # inside the expiry margin
        (-60, None, False, LoginNeed.PASSWORD_REQUIRED),
        (7 * 86400, SYNTHETIC.password, True, LoginNeed.REPLACED),  # REPLACED wins over NONE
    ],
)
async def test_cloud_status_login_need_never_contacts_the_cloud(
    cache: SessionCache,
    expires_in: float,
    cached_password: str | None,
    latched: bool,
    need: LoginNeed,
) -> None:
    _warm_session(cache, expires_in=expires_in)
    if cached_password:
        cache.set_password(cached_password)
    if latched:
        cache.set_replaced()
    with aioresponses() as mock:
        async with aiohttp.ClientSession() as session:
            status = EufyCloudApi(session, cache, SYNTHETIC.email, None, region="eu").cloud_status()
        assert not mock.requests
    assert status.login_need is need
    assert status.password_cached is (cached_password is not None)
    assert status.session_expires_in == pytest.approx(max(expires_in, 0.0), abs=5)
    assert status.logins_in_window == 0
    assert status.next_login_allowed_in == 0.0
    assert status.last_login_attempt_age is None


async def test_cloud_status_next_login_matches_the_budget_refusal(cache: SessionCache) -> None:
    cache.section("throttle")["logins"] = [time.time() - 3000, time.time() - 2000, time.time() - 10]
    with aioresponses() as mock:
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            status = api.cloud_status()
            with pytest.raises(LoginLimitedError) as caught:
                await api.async_login()
        assert not mock.requests
    assert status.logins_in_window == 3
    assert (status.login_budget, status.login_window) == (
        const.LOGIN_BUDGET,
        const.LOGIN_BUDGET_WINDOW_SECONDS,
    )
    assert caught.value.retry_after is not None
    assert (caught.value.origin, caught.value.scope) == ("budget", "eu")
    assert status.next_login_allowed_in == pytest.approx(caught.value.retry_after, abs=1)
    assert status.regions["eu"].next_login_allowed_in == pytest.approx(
        caught.value.retry_after, abs=1
    )
    assert status.last_login_attempt_age == pytest.approx(10, abs=5)
    assert status.login_hold_off is None
    assert status.request_hold_off is None


async def test_cloud_status_counts_logins_per_cluster(cache: SessionCache) -> None:
    """The budget is per cluster: the account-wide count is the fullest cluster's."""
    now = time.time()
    cache.section("throttle")["logins"] = {"eu": [now - 60, now - 30], "us": [now - 10]}
    async with aiohttp.ClientSession() as session:
        status = EufyCloudApi(session, cache, SYNTHETIC.email, None).cloud_status()
    assert status.logins_in_window == 2
    assert {r: s.logins_in_window for r, s in status.regions.items()} == {"eu": 2, "us": 1}
    assert status.next_login_allowed_in == 0.0


@pytest.mark.parametrize("limit", ["budget", "hold-off"])
async def test_cloud_status_next_login_covers_the_region_with_every_scope_suspended(
    cache: SessionCache, limit: str
) -> None:
    """A forced login goes to the first region even when no scope is in use."""
    now = time.time()
    cache.section("cloud")["listed"] = {r: {"devices": 0, "at": now} for r in const.REGIONS}
    if limit == "budget":
        cache.section("throttle")["logins"] = {"eu": [now - 10] * const.LOGIN_BUDGET}
    else:
        cache.hold_off("login", 600, region="eu")
    with aioresponses() as mock:
        async with aiohttp.ClientSession() as session:
            api = EufyCloudApi(session, cache, SYNTHETIC.email, SYNTHETIC.password)
            status = api.cloud_status()
            with pytest.raises(LoginLimitedError) as caught:
                await api.async_login(force=True)
        assert not any(url.path == const.LOGIN_PATH for _method, url in mock.requests)
    assert not any(region.in_use for region in status.regions.values())
    assert caught.value.retry_after is not None
    assert status.next_login_allowed_in == pytest.approx(caught.value.retry_after, abs=1)
    assert (status.login_hold_off is not None) is (limit == "hold-off")


@pytest.mark.parametrize(("failing", "spent"), [("login", 1), ("exchange", 0)])
async def test_a_login_is_counted_once_it_is_sent(
    fake_mega: FakeMega, cache: SessionCache, failing: str, spent: int
) -> None:
    host, path = {
        "login": (const.cluster_host("passport", "eu"), const.LOGIN_PATH),
        "exchange": (const.cluster_host("openapi", "eu"), const.KEY_EXCHANGE_PATH),
    }[failing]
    with aioresponses() as mock:
        mock.post(
            f"https://{host}{path}", exception=aiohttp.ClientConnectionError("down"), repeat=True
        )
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            before = api.cloud_status().logins_in_window
            with pytest.raises(CommunicationError):
                await api.async_login()
            after = api.cloud_status().logins_in_window
    assert after - before == spent


async def test_cloud_status_reports_refresh_state_per_station(cache: SessionCache) -> None:
    other_sn = "T8030P2000067890"
    cache.set_cipher_key(SYNTHETIC.station_sn, 40, FAKE_ECC_KEY)
    cache.set_cipher_key(other_sn, 40, FAKE_ECC_KEY)
    cache.note_refresh("cipher", SYNTHETIC.station_sn)
    cache.note_key_refresh(other_sn)
    cache.note_refresh("owner")
    async with aiohttp.ClientSession() as session:
        status = _api(session, cache).cloud_status()
    a, b = status.stations[SYNTHETIC.station_sn], status.stations[other_sn]
    assert a.cipher_refresh_age == pytest.approx(0, abs=5)
    assert not a.key_refresh_outstanding
    assert a.next_automatic_refresh_in == pytest.approx(const.FORCED_REFRESH_COOLDOWN, abs=5)
    assert b.cipher_refresh_age is None
    assert b.key_refresh_outstanding
    assert b.next_automatic_refresh_in == pytest.approx(const.KEY_REFRESH_SLOW_RETRY, abs=5)
    assert status.device_list_refresh_age == pytest.approx(0, abs=5)


async def test_a_cipher_cooldown_does_not_block_another_station(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    other_sn = "T8030P2000067890"
    fake_mega.devices = [
        {
            "device_sn": sn,
            "device_type": 18,
            "member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id},
        }
        for sn in (SYNTHETIC.station_sn, other_sn)
    ]
    fake_mega.cipher_objects = [{"cipher_id": 40, "ecc_private_key": FAKE_ECC_KEY}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            await api.async_get_cipher_key(SYNTHETIC.station_sn, refresh=True)
            assert await api.async_get_cipher_key(other_sn, refresh=True) == FAKE_ECC_KEY


# ── reauthenticate ───────────────────────────────────────────────────────────


def _warm_with_old_password(cache: SessionCache) -> None:
    _warm_session(cache, expires_in=7 * 86400)
    cache.set_password("old")


async def test_reauthenticate_logs_in_on_a_warm_cache_and_replaces_the_password(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    _warm_with_old_password(cache)
    cache.note_key_refresh(SYNTHETIC.station_sn)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = EufyCloudApi(session, cache, SYNTHETIC.email, "old", region="eu")
            await api.async_reauthenticate("new")
            await api.async_login()  # the new session is reused
    assert fake_mega.login_calls == 1
    assert cache.password == "new"
    assert cache.cloud_session("eu")["auth_token"] == FAKE_AUTH_TOKEN
    assert cache.key_refresh_outstanding(SYNTHETIC.station_sn) is None
    assert api._password == "new"  # a given password does not outlive the change


async def test_a_rejected_reauthentication_keeps_the_cached_password(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    _warm_with_old_password(cache)
    fake_mega.login_code = int(const.CloudCode.EMAIL_OR_PASSWORD_ERROR)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = EufyCloudApi(session, cache, SYNTHETIC.email, None, region="eu")
            before = api.cloud_status().logins_in_window
            with pytest.raises(AuthenticationError):
                await api.async_reauthenticate("new")
            assert api.cloud_status().logins_in_window == before + 1
    assert cache.password == "old"
    assert cache.cloud_session("eu")["auth_token"] == "old-token"


async def test_reauthenticate_honours_the_login_budget(cache: SessionCache) -> None:
    _warm_with_old_password(cache)
    cache.section("throttle")["logins"] = [time.time() - 60] * const.LOGIN_BUDGET
    with aioresponses() as mock:
        async with aiohttp.ClientSession() as session:
            with pytest.raises(LoginLimitedError):
                await EufyCloudApi(
                    session, cache, SYNTHETIC.email, None, region="eu"
                ).async_reauthenticate("new")
        assert not mock.requests
    assert cache.password == "old"


async def test_reauthenticate_respects_the_replaced_latch_unless_taking_over(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    _warm_with_old_password(cache)
    cache.set_replaced()
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = EufyCloudApi(session, cache, SYNTHETIC.email, None, region="eu")
            with pytest.raises(SessionReplacedError):
                await api.async_reauthenticate("new")
            assert not mock.requests
            await api.async_reauthenticate("new", take_over=True)
    assert fake_mega.login_calls == 1
    assert not api.session_replaced
    assert cache.password == "new"


async def test_a_reauthentication_challenge_stores_the_password_only_once_answered(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    _warm_with_old_password(cache)
    fake_mega.login_code = int(const.CloudCode.NEED_VERIFY_CODE)
    fake_mega.login_extra = {"login_id": "login-1"}
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = EufyCloudApi(session, cache, SYNTHETIC.email, None, region="eu")
            with pytest.raises(LoginChallengeError) as caught:
                await api.async_reauthenticate("new")
            assert cache.password == "old"
            fake_mega.login_code = 0
            await api.async_reauthenticate(
                "new", verify_code="123456", login_id=caught.value.login_id
            )
    assert caught.value.login_id == "login-1"
    assert fake_mega.calls[-1] == ("login", fake_mega.calls[-1][1])
    assert fake_mega.calls[-1][1]["verify_code"] == "123456"
    assert fake_mega.calls[-1][1]["login_id"] == "login-1"
    assert cache.password == "new"


async def test_device_list_cache_keeps_params_for_on_demand_and_drops_for_homebase(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [
        {
            "device_sn": "T8170P0000000000",
            "device_name": "SoloCam",
            "params": [{"param_type": 1101, "param_value": "87"}],
        },
        {
            "device_sn": "T8030P0000000000",
            "device_name": "HomeBase",
            "params": [{"param_type": 1101, "param_value": "87"}],
        },
    ]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            await api.async_get_devices()

    stored = cache.cached_devices()
    assert stored is not None
    assert len(stored) == 2

    # T8170 is on-demand, should have params
    on_demand = next(d for d in stored if d["device_sn"] == "T8170P0000000000")
    assert "params" in on_demand

    # T8030 is HomeBase, should not have params
    homebase = next(d for d in stored if d["device_sn"] == "T8030P0000000000")
    assert "params" not in homebase


async def test_dsk_fetch_caches_until_it_expires(fake_mega: FakeMega, cache: SessionCache) -> None:

    fake_mega.devices = [
        {
            "device_sn": SYNTHETIC.station_sn,
            "device_type": 48,
            "member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id},
        },
    ]
    fake_mega.dsk_objects = [
        {
            "device_sn": SYNTHETIC.station_sn,
            "dsk_key": "the-dsk-value",
            "expiration": time.time() + 3600,
        }
    ]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            assert await api.async_get_dsk_key(SYNTHETIC.station_sn) == "the-dsk-value"
            calls_before = len(fake_mega.calls)
            # Cached: a second call makes no request, and it lands in the store.
            assert await api.async_get_dsk_key(SYNTHETIC.station_sn) == "the-dsk-value"
            assert len(fake_mega.calls) == calls_before
    cached = cache.dsk_key(SYNTHETIC.station_sn)
    assert cached is not None
    assert cached[0] == "the-dsk-value"
    dsk_body = next(payload for name, payload in fake_mega.calls if name == "dsk")
    assert dsk_body["station_sns"] == [SYNTHETIC.station_sn]
    assert dsk_body["device_dsks"][0]["device_sn"] == SYNTHETIC.station_sn


async def test_dsk_refresh_passes_the_stale_key_as_invalid(
    fake_mega: FakeMega, cache: SessionCache
) -> None:

    fake_mega.devices = [
        {
            "device_sn": SYNTHETIC.station_sn,
            "device_type": 48,
            "member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id},
        },
    ]
    fake_mega.dsk_objects = [
        {"device_sn": SYNTHETIC.station_sn, "dsk_key": "first", "expiration": time.time() + 3600}
    ]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            assert await api.async_get_dsk_key(SYNTHETIC.station_sn) == "first"
            fake_mega.dsk_objects = [
                {
                    "device_sn": SYNTHETIC.station_sn,
                    "dsk_key": "second",
                    "expiration": time.time() + 3600,
                }
            ]
            assert await api.async_get_dsk_key(SYNTHETIC.station_sn, refresh=True) == "second"
    refresh_body = [payload for name, payload in fake_mega.calls if name == "dsk"][-1]
    assert refresh_body["device_dsks"][0]["invalid_dsk"] == "first"


async def test_dsk_expired_cache_is_refetched(fake_mega: FakeMega, cache: SessionCache) -> None:

    fake_mega.devices = [
        {
            "device_sn": SYNTHETIC.station_sn,
            "device_type": 48,
            "member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id},
        },
    ]
    cache.set_dsk_key(SYNTHETIC.station_sn, "stale", time.time() + 60)  # inside the margin
    fake_mega.dsk_objects = [
        {"device_sn": SYNTHETIC.station_sn, "dsk_key": "fresh", "expiration": time.time() + 3600}
    ]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            assert await api.async_get_dsk_key(SYNTHETIC.station_sn) == "fresh"


async def test_empty_dsk_response_is_an_empty_response_error(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.devices = [
        {
            "device_sn": SYNTHETIC.station_sn,
            "device_type": 48,
            "member": {"admin_user_id": FAKE_OWNER_ID, "member_user_id": SYNTHETIC.account_id},
        },
    ]
    fake_mega.dsk_objects = None  # code 0, empty device_dsks
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(EmptyResponseError):
                await api.async_get_dsk_key(SYNTHETIC.station_sn)


class DskFetches:
    """Stands in for ``EufyCloudApi._fetch_dsk``: records each request's station and
    ``invalid_dsk``, holds it until ``release`` is set (when given), then answers
    ``key{n}`` for the n-th request, or raises the next of ``errors`` (each once), else
    ``error``."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.sent: list[tuple[str, str]] = []
        self.logins: list[bool] = []
        """Each request's ``login``, in order."""
        self.started = asyncio.Event()
        self.release: dict[str, asyncio.Event] = {}
        self.keys: list[str] = []
        self.errors: list[Exception] = []
        self.error: Exception | None = None

        async def fetch(
            api: EufyCloudApi, station_sn: str, *, invalid_dsk: str, login: bool
        ) -> Any:
            self.sent.append((station_sn, invalid_dsk))
            self.logins.append(login)
            number = len(self.sent)
            self.started.set()
            if (gate := self.release.get(station_sn)) is not None:
                await gate.wait()
            await asyncio.sleep(0)
            if self.errors:
                raise self.errors.pop(0)
            if self.error is not None:
                raise self.error
            key = self.keys.pop(0) if self.keys else f"key{number}"
            return key, time.time() + 3600

        monkeypatch.setattr(EufyCloudApi, "_fetch_dsk", fetch)


async def test_concurrent_dsk_callers_share_one_fetch_and_its_error(
    monkeypatch: pytest.MonkeyPatch, cache: SessionCache
) -> None:
    """Callers asking while a station's fetch runs share its outcome: one request,
    and a failure reaches every caller instead of each running its own fetch."""
    fetches = DskFetches(monkeypatch)
    fetches.error = CommunicationError("timed out")
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        results = await asyncio.gather(
            *(api.async_get_dsk_key(SYNTHETIC.station_sn) for _ in range(3)),
            return_exceptions=True,
        )
        assert [type(result) for result in results] == [CommunicationError] * 3
        assert len(fetches.sent) == 1
        fetches.error = None
        assert await api.async_get_dsk_key(SYNTHETIC.station_sn) == "key2"  # not latched


async def test_dsk_fetches_of_two_stations_run_at_once(
    monkeypatch: pytest.MonkeyPatch, cache: SessionCache
) -> None:
    """A slow fetch for one station does not hold another station's fetch."""
    fetches = DskFetches(monkeypatch)
    fetches.release[SYNTHETIC.station_sn] = asyncio.Event()
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        held = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
        await fetches.started.wait()
        other = await asyncio.wait_for(api.async_get_dsk_key(SYNTHETIC.camera_sn), 1)
        assert not held.done()
        fetches.release[SYNTHETIC.station_sn].set()
        assert (await held, other) == ("key1", "key2")


async def test_a_dsk_fetch_without_login_never_logs_in(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """No session: refused before sending; an expired one: no login, the token kept."""
    fake_mega.dsk_objects = [
        {"device_sn": SYNTHETIC.station_sn, "dsk_key": "k", "expiration": time.time() + 3600}
    ]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await cache.async_load()
            with pytest.raises(NoCachedSessionError):
                await api.async_get_dsk_key(SYNTHETIC.station_sn, login=False)
            assert fake_mega.calls == []
            await api.async_login()
            fake_mega.code_once["dsk"] = int(const.CloudCode.SESSION_TIMEOUT)
            with pytest.raises(NoCachedSessionError):
                await api.async_get_dsk_key(SYNTHETIC.station_sn, login=False)
            assert await api.async_get_dsk_key(SYNTHETIC.station_sn, login=False) == "k"
    assert fake_mega.login_calls == 1


@pytest.mark.parametrize("login", [True, False])
async def test_a_caller_that_may_log_in_fetches_again_after_a_shared_fetch_that_may_not(
    monkeypatch: pytest.MonkeyPatch, cache: SessionCache, login: bool
) -> None:
    """A fetch started with ``login=False`` that found no session is no answer for a
    caller allowed to log in: it fetches again with a login. One that may not log in
    either shares the refusal."""
    fetches = DskFetches(monkeypatch)
    fetches.errors = [NoCachedSessionError("no session")]
    gate = fetches.release[SYNTHETIC.station_sn] = asyncio.Event()
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        first = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn, login=False))
        await fetches.started.wait()
        second = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn, login=login))
        await asyncio.sleep(0)
        gate.set()
        results = await asyncio.gather(first, second, return_exceptions=True)
    assert isinstance(results[0], NoCachedSessionError)
    if login:
        assert results[1] == "key2"
        assert fetches.logins == [False, True]
    else:
        assert isinstance(results[1], NoCachedSessionError)
        assert fetches.logins == [False]


async def test_a_cancelled_dsk_fetch_is_redone_by_a_waiting_caller(
    monkeypatch: pytest.MonkeyPatch, cache: SessionCache
) -> None:
    """The caller running the fetch is cancelled: a caller that waited for it fetches
    again rather than failing with the other caller's cancellation."""
    fetches = DskFetches(monkeypatch)
    gate = fetches.release[SYNTHETIC.station_sn] = asyncio.Event()
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        first = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
        await fetches.started.wait()
        second = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
        await asyncio.sleep(0)
        first.cancel()
        await asyncio.sleep(0)
        gate.set()
        assert await asyncio.wait_for(second, 1) == "key2"
        assert first.cancelled()
        assert len(fetches.sent) == 2


async def test_a_cancelled_waiter_leaves_the_dsk_fetch_running(
    monkeypatch: pytest.MonkeyPatch, cache: SessionCache
) -> None:
    """A caller cancelled while it waits for another's fetch ends cancelled; the
    fetch goes on for the caller that started it."""
    fetches = DskFetches(monkeypatch)
    gate = fetches.release[SYNTHETIC.station_sn] = asyncio.Event()
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        first = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
        await fetches.started.wait()
        waiter = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
        await asyncio.sleep(0)
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        gate.set()
        assert await first == "key1"
        assert len(fetches.sent) == 1


async def test_a_waiter_cancelled_with_the_fetching_caller_ends_cancelled(
    monkeypatch: pytest.MonkeyPatch, cache: SessionCache
) -> None:
    """Cancelled in the same tick as the caller running the fetch, a waiting caller
    ends cancelled instead of starting a fetch of its own."""
    fetches = DskFetches(monkeypatch)
    fetches.release[SYNTHETIC.station_sn] = asyncio.Event()
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        first = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
        await fetches.started.wait()
        waiter = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
        await asyncio.sleep(0)
        first.cancel()
        waiter.cancel()
        for task in (first, waiter):
            with pytest.raises(asyncio.CancelledError):
                await task
    assert len(fetches.sent) == 1


async def test_a_waiter_cancelled_after_the_fetch_was_dropped_ends_cancelled(
    monkeypatch: pytest.MonkeyPatch, cache: SessionCache
) -> None:
    """Cancelled after the caller running the fetch has dropped it but before it
    resumes, a waiting caller ends cancelled instead of starting a fetch of its own."""
    fetches = DskFetches(monkeypatch)
    fetches.release[SYNTHETIC.station_sn] = asyncio.Event()
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        first = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
        await fetches.started.wait()
        waiter = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
        await asyncio.sleep(0)
        first.cancel()
        await asyncio.sleep(0)
        assert first.done()
        assert not waiter.done()
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(waiter, 1)
    assert len(fetches.sent) == 1


async def test_a_shared_dsk_failure_after_a_waiter_left_reaches_no_loop_handler(
    monkeypatch: pytest.MonkeyPatch, cache: SessionCache
) -> None:
    """A waiter cancelled before the shared fetch fails leaves nothing for the event
    loop's exception handler (Home Assistant logs those as errors)."""
    fetches = DskFetches(monkeypatch)
    gate = fetches.release[SYNTHETIC.station_sn] = asyncio.Event()
    fetches.error = CommunicationError("timed out")
    loop = asyncio.get_running_loop()
    reported: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, context: reported.append(context))
    try:
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            first = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
            await fetches.started.wait()
            waiter = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
            await asyncio.sleep(0)
            waiter.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiter
            gate.set()
            with pytest.raises(CommunicationError):
                await first
            for _ in range(3):
                await asyncio.sleep(0)
            gc.collect()
    finally:
        loop.set_exception_handler(None)
    assert reported == []


async def test_a_fetched_dsk_is_shared_even_when_its_caller_is_cancelled_saving_it(
    monkeypatch: pytest.MonkeyPatch, cache: SessionCache
) -> None:
    """The key is handed to waiting callers once it is cached, before the save: a
    caller cancelled during the save costs no second fetch."""
    fetches = DskFetches(monkeypatch)
    gate = fetches.release[SYNTHETIC.station_sn] = asyncio.Event()
    saving = asyncio.Event()
    hold = asyncio.Event()

    async def slow_save() -> None:
        saving.set()
        await hold.wait()

    monkeypatch.setattr(cache, "async_save", slow_save)
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        first = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
        await fetches.started.wait()
        waiter = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn, refresh=True))
        await asyncio.sleep(0)
        gate.set()
        await saving.wait()
        first.cancel()
        assert await asyncio.wait_for(waiter, 1) == "key1"
        with pytest.raises(asyncio.CancelledError):
            await first
    assert len(fetches.sent) == 1


async def test_a_fetched_dsk_is_saved_to_the_store(monkeypatch: pytest.MonkeyPatch) -> None:
    DskFetches(monkeypatch)
    store = MemoryStore()
    async with aiohttp.ClientSession() as session:
        api = _api(session, SessionCache(store, SYNTHETIC.email))
        await api.async_get_dsk_key(SYNTHETIC.station_sn)
    reloaded = SessionCache(store, SYNTHETIC.email)
    await reloaded.async_load()
    saved = reloaded.dsk_key(SYNTHETIC.station_sn)
    assert saved is not None
    assert saved[0] == "key1"


async def test_a_failed_dsk_fetch_nobody_shared_logs_nothing(
    monkeypatch: pytest.MonkeyPatch, cache: SessionCache, caplog: pytest.LogCaptureFixture
) -> None:
    fetches = DskFetches(monkeypatch)
    fetches.error = CommunicationError("timed out")
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        with pytest.raises(CommunicationError):
            await api.async_get_dsk_key(SYNTHETIC.station_sn)
    gc.collect()
    assert not [record for record in caplog.records if record.name == "asyncio"]


async def test_a_stale_dsk_is_replaced_without_naming_it_invalid(
    monkeypatch: pytest.MonkeyPatch, cache: SessionCache
) -> None:
    """A cached key inside the margin is fetched anew with an empty ``invalid_dsk``:
    only ``refresh`` asks the server to rotate the key."""
    fetches = DskFetches(monkeypatch)
    cache.set_dsk_key(SYNTHETIC.station_sn, "old", time.time() + 60)
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        assert await api.async_get_dsk_key(SYNTHETIC.station_sn) == "key1"
    assert fetches.sent == [(SYNTHETIC.station_sn, "")]


async def test_concurrent_refreshes_rotate_the_rejected_key_once(
    monkeypatch: pytest.MonkeyPatch, cache: SessionCache
) -> None:
    """Two callers refreshing at once both reject the cached key: one request names
    it invalid, and neither names the key the other just fetched."""
    fetches = DskFetches(monkeypatch)
    cache.set_dsk_key(SYNTHETIC.station_sn, "old", time.time() + 3600)
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        keys = await asyncio.gather(
            *(api.async_get_dsk_key(SYNTHETIC.station_sn, refresh=True) for _ in range(2))
        )
    assert keys == ["key1", "key1"]
    assert fetches.sent == [(SYNTHETIC.station_sn, "old")]


@pytest.mark.parametrize(
    ("answers", "sent", "key"),
    [
        (["new"], [""], "new"),
        (["old", "new"], ["", "old"], "new"),
    ],
    ids=["fresh-key-shared", "same-key-rotated"],
)
async def test_a_refresh_during_a_plain_fetch_rotates_only_the_rejected_key(
    monkeypatch: pytest.MonkeyPatch,
    cache: SessionCache,
    answers: list[str],
    sent: list[str],
    key: str,
) -> None:
    """A refresh asked while a plain fetch of a stale key runs takes that fetch's key
    when it differs from the one it rejects, else rotates the rejected key."""
    fetches = DskFetches(monkeypatch)
    fetches.keys = list(answers)
    gate = fetches.release[SYNTHETIC.station_sn] = asyncio.Event()
    cache.set_dsk_key(SYNTHETIC.station_sn, "old", time.time() + 60)
    async with aiohttp.ClientSession() as session:
        api = _api(session, cache)
        plain = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn))
        await fetches.started.wait()
        refresh = asyncio.create_task(api.async_get_dsk_key(SYNTHETIC.station_sn, refresh=True))
        await asyncio.sleep(0)
        gate.set()
        assert (await plain, await refresh) == (answers[0], key)
    assert fetches.sent == [(SYNTHETIC.station_sn, invalid) for invalid in sent]


# ── firmware (OTA) ───────────────────────────────────────────────────────────

_ROM_UPDATE = {
    "device_type": "T8030_Kit",
    "rom_version": 700,
    "rom_version_name": "3.9.0.0",
    "force_upgrade": False,
    "introduction": "Stability fixes.",
    "full_package": {
        "file_md5": "0123456789abcdef0123456789abcdef",
        "file_name": "T8030_3.9.0.0.bin",
        "file_path": "https://cdn.eufylife.com/fw/T8030_3.9.0.0.bin",
        "file_size": 12345678,
    },
}


async def test_check_firmware_up_to_date_is_none(fake_mega: FakeMega, cache: SessionCache) -> None:
    fake_mega.rom_version_data = None  # the OTA "up to date" answer (code 20004 in data)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            update = await api.async_check_firmware(
                SYNTHETIC.station_sn, ota_type="T8030_Kit", current_version_name="3.8.7.4"
            )
    assert update is None
    body = next(payload for name, payload in fake_mega.calls if name == "ota")
    assert body["device_sn"] == SYNTHETIC.station_sn
    assert body["sn"] == SYNTHETIC.station_sn
    assert body["device_type"] == "T8030_Kit"
    assert body["current_version_name"] == "3.8.7.4"
    assert body["transaction"]


async def test_check_firmware_parses_available_update(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.rom_version_data = _ROM_UPDATE
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            update = await api.async_check_firmware(
                SYNTHETIC.station_sn, ota_type="T8030_Kit", current_version_name="3.8.7.4"
            )
    assert update is not None
    assert update.device_sn == SYNTHETIC.station_sn
    assert update.version_name == "3.9.0.0"
    assert update.rom_version == 700
    assert update.download_url == "https://cdn.eufylife.com/fw/T8030_3.9.0.0.bin"
    assert update.md5 == "0123456789abcdef0123456789abcdef"
    assert update.size_bytes == 12345678
    assert update.notes == "Stability fixes."
    assert update.forced is False
    # The serial is redacted out of the repr (it lands in logs / HA diagnostics).
    assert SYNTHETIC.station_sn not in repr(update)


async def test_check_firmware_without_full_package_is_none(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    # A code-0 answer that names a version but carries no downloadable package is not an update.
    fake_mega.rom_version_data = {"rom_version_name": "3.9.0.0", "upgrade_flag": 0}
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            update = await api.async_check_firmware(
                SYNTHETIC.station_sn, ota_type="T8030_Kit", current_version_name="3.8.7.4"
            )
    assert update is None


# ── push pictures ────────────────────────────────────────────────────────────

_FACE_ID = 0x1A2B3C
_FACE_URL = "https://faces.example.invalid/face.jpg?sig=x"


async def test_get_faces_sends_the_apps_body_on_the_security_realm(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.arming_data["faces"] = [
        {"ai_face_id": _FACE_ID, "face_url": _FACE_URL, "is_stranger": 1, "create_time": 7,
         "status": 1, "feature": "vector", "face_path": "p"},
        {"ai_face_id": 0, "face_url": _FACE_URL},  # no face id: skipped
    ]  # fmt: skip
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            faces = await api.async_get_faces([_FACE_ID], SYNTHETIC.camera_sn)
    assert [body for name, body in fake_mega.calls if name == "faces"] == [
        {"ai_face_ids": [_FACE_ID], "station_sn": SYNTHETIC.camera_sn}
    ]
    assert fake_mega.refused == []  # a security-realm identity with token and gtoken
    assert fake_mega.headers["faces"][0]["category"] == const.CATEGORY
    assert faces == [
        CloudFace(face_id=_FACE_ID, face_url=_FACE_URL, stranger=True, created_at=7, status=1)
    ]


@pytest.mark.parametrize(
    ("setup", "error"),
    [
        (lambda f: f.code_once.update(faces=10000), CloudApiError),
        (lambda f: f.arming_data.update(faces={"ai_face_id": 1}), ProtocolError),
    ],
)
async def test_get_faces_raises_typed_errors(
    fake_mega: FakeMega,
    cache: SessionCache,
    setup: Callable[[FakeMega], None],
    error: type[EufySecurityError],
) -> None:
    setup(fake_mega)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(error):
                await api.async_get_faces([1], SYNTHETIC.camera_sn)


async def test_get_faces_with_no_record_is_an_empty_list(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            assert await api.async_get_faces([1], SYNTHETIC.camera_sn) == []


@pytest.mark.parametrize(
    ("url", "credentials"),
    [
        ("https://pictures.eufylife.com/p.jpg", True),
        ("https://eufy.com/p.jpg", True),
        ("https://faces.example.invalid/f.jpg?sig=x", False),
        ("https://noteufy.com/p.jpg", False),
    ],
)
async def test_a_picture_url_gets_the_session_token_only_on_eufy_hosts(
    fake_mega: FakeMega, cache: SessionCache, url: str, credentials: bool
) -> None:
    sent: list[dict[str, str]] = []

    def answer(_url: object, **kwargs: Any) -> CallbackResult:
        sent.append(dict(kwargs["headers"]))
        return CallbackResult(status=200, body=b"\xff\xd8jpeg")

    with aioresponses() as mock:
        fake_mega.install(mock)
        mock.get(url, callback=answer)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            assert await api.async_fetch_picture(url) == b"\xff\xd8jpeg"
    headers = sent[0]
    assert headers["app-name"] == const.APP_NAME
    assert ("x-auth-token" in headers) is credentials
    assert ("gtoken" in headers) is credentials
    if credentials:
        assert headers["x-auth-token"] == FAKE_AUTH_TOKEN
        assert headers["gtoken"] == crypto.gtoken(SYNTHETIC.account_id)


async def test_a_picture_url_without_a_session_gets_no_token_and_no_login(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    url = "https://pictures.eufylife.com/p.jpg"
    with aioresponses() as mock:
        fake_mega.install(mock)
        mock.get(url, body=b"\xff\xd8")
        async with aiohttp.ClientSession() as session:
            assert await _api(session, cache).async_fetch_picture(url) == b"\xff\xd8"
    assert fake_mega.login_calls == 0


@pytest.mark.parametrize(
    ("answer", "error"),
    [
        ({"status": 404}, CloudApiError),
        ({"exception": aiohttp.ClientConnectionError("down")}, CommunicationError),
        ({"body": b"x" * 65}, ProtocolError),
    ],
)
async def test_a_picture_download_raises_typed_errors(
    fake_mega: FakeMega,
    cache: SessionCache,
    monkeypatch: pytest.MonkeyPatch,
    answer: dict[str, Any],
    error: type[EufySecurityError],
) -> None:
    monkeypatch.setattr(const, "PICTURE_MAX_BYTES", 64)
    url = "https://faces.example.invalid/f.jpg"
    with aioresponses() as mock:
        mock.get(url, **answer)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(error) as raised:
                await _api(session, cache).async_fetch_picture(url)
    if error is CloudApiError:
        assert cast(CloudApiError, raised.value).code == 404


@pytest.mark.parametrize("url", ["http://pictures.eufylife.com/p.jpg", "/zx/Camera00/p.jpg"])
async def test_a_picture_url_must_be_https(cache: SessionCache, url: str) -> None:
    async with aiohttp.ClientSession() as session:
        with pytest.raises(UnsupportedError):
            await _api(session, cache).async_fetch_picture(url)
