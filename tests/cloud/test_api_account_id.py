"""Which of a login answer's two ids is the account's, and a session refused right after
its login."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import aiohttp
import pytest
from aioresponses import aioresponses
from multidict import CIMultiDict, CIMultiDictProxy
from yarl import URL

from eufy_home_security import set_wire_logging
from eufy_home_security._logging import Answer
from eufy_home_security.cloud import const, crypto
from eufy_home_security.cloud.api import EufyCloudApi
from eufy_home_security.exceptions import (
    CloudApiError,
    CommunicationError,
    EufySecurityError,
    LoginChallengeError,
    NoCachedSessionError,
    SessionRejectedError,
    SessionReplacedError,
    StorageError,
)
from eufy_home_security.storage import MemoryStore, SessionCache
from eufy_home_security.testing import SYNTHETIC

from .conftest import FAKE_AUTH_TOKEN, FAKE_ECC_KEY, FAKE_OWNER_ID, FAKE_PENDING_TOKEN, FakeMega

OTHER_ID = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c"
"""An ``ap_cloud_user_id`` that is not the account's ``user_id``."""

_STATION = {"device_sn": SYNTHETIC.station_sn, "device_type": 18}


def _api(session: aiohttp.ClientSession, cache: SessionCache) -> EufyCloudApi:
    return EufyCloudApi(session, cache, SYNTHETIC.email, SYNTHETIC.password, region="eu")


async def _reloaded(store: MemoryStore) -> SessionCache:
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_load()
    return cache


def _refuse_every_gtoken(fake_mega: FakeMega) -> None:
    """The gateway holds another id for the token than the login answer named."""
    fake_mega.gateway_id = FAKE_OWNER_ID


# ── which id ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("ids", "own"),
    [
        ({"ap_cloud_user_id": OTHER_ID, "user_id": SYNTHETIC.account_id}, SYNTHETIC.account_id),
        (
            {"ap_cloud_user_id": SYNTHETIC.account_id, "user_id": SYNTHETIC.account_id},
            SYNTHETIC.account_id,
        ),
        ({"user_id": SYNTHETIC.account_id}, SYNTHETIC.account_id),
        ({"ap_cloud_user_id": OTHER_ID}, OTHER_ID),
        ({"ap_cloud_user_id": OTHER_ID, "user_id": ""}, OTHER_ID),
    ],
    ids=["different", "equal", "only user_id", "only ap_cloud_user_id", "empty user_id"],
)
@pytest.mark.parametrize("with_code", [False, True], ids=["plain", "with code"])
async def test_the_session_runs_under_the_login_answers_user_id(
    fake_mega: FakeMega, cache: SessionCache, ids: dict[str, str], own: str, with_code: bool
) -> None:
    """``user_id`` whatever ``ap_cloud_user_id`` says, the other only without it; the same
    for a login that needed an e-mailed code. One login serves the device list."""
    for key in ("ap_cloud_user_id", "user_id"):
        fake_mega.login_data.pop(key)
    fake_mega.login_data.update(ids)
    fake_mega.devices = [_STATION]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            if with_code:
                fake_mega.two_step = {"eu"}
                with pytest.raises(LoginChallengeError) as challenge:
                    await api.async_login()
                assert challenge.value.code_requested
                await api.async_login(verify_code="123456")
            else:
                await api.async_login()
            devices = await api.async_get_devices()
    assert [d.device_sn for d in devices] == [SYNTHETIC.station_sn]
    assert api.user_id == cache.cloud_session("eu")["user_id"] == own
    assert fake_mega.refused == []
    assert fake_mega.login_calls == (2 if with_code else 1)
    assert [token for token, _ in fake_mega.code_requests] == [FAKE_PENDING_TOKEN] * with_code


async def test_a_member_with_two_ids_asks_for_the_owners_key(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """The member record names the account by its ``user_id``, so the station's owner is
    found; the security realm takes the same id in ``gtoken``."""
    fake_mega.login_data["ap_cloud_user_id"] = OTHER_ID
    member = {
        "admin_user_id": FAKE_OWNER_ID,
        "member_type": 1,
        "member_user_id": SYNTHETIC.account_id,
    }
    fake_mega.devices = [{**_STATION, "member": member}]
    fake_mega.cipher_objects = [{"cipher_id": 40, "ecc_private_key": FAKE_ECC_KEY}]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            assert await _api(session, cache).async_get_cipher_key(SYNTHETIC.station_sn)
    (body,) = [body for name, body in fake_mega.calls if name == "ciphers"]
    assert body["user_id"] == FAKE_OWNER_ID
    assert fake_mega.headers["ciphers"][0]["gtoken"] == crypto.gtoken(SYNTHETIC.account_id)
    assert fake_mega.refused == []


# ── a session refused right after its login ──────────────────────────────────


async def test_a_session_refused_right_after_its_login_costs_no_other_login(
    fake_mega: FakeMega, caplog: pytest.LogCaptureFixture
) -> None:
    """One typed error per call and no login, also after a restart; the session and the
    password stay. Neither the error nor the log shows the token or an id."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security")
    _refuse_every_gtoken(fake_mega)
    store = MemoryStore()
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, await _reloaded(store))
            await api.async_login()
            errors = []
            for client in (api, api, _api(session, await _reloaded(store))):
                with pytest.raises(SessionRejectedError) as caught:
                    await client.async_get_devices(refresh=True)
                errors.append(caught.value)
                assert not client.session_replaced
    assert fake_mega.login_calls == 1
    assert [name for name, _ in fake_mega.refused] == ["devices"] * 3
    assert {error.code for error in errors} == {401}
    assert "refuses the session the last eu login gave" in str(errors[0])
    kept = await _reloaded(store)
    assert kept.cloud_session("eu")["auth_token"] == FAKE_AUTH_TOKEN
    assert kept.password == SYNTHETIC.password
    assert "gtoken not equal userid error" in caplog.text
    gtoken = crypto.gtoken(SYNTHETIC.account_id)
    for text in (caplog.text, *map(str, errors), *(str(e.__cause__) for e in errors)):
        for private in (FAKE_AUTH_TOKEN, SYNTHETIC.account_id, gtoken):
            assert private not in text


async def test_a_body_code_401_right_after_the_login_names_no_token(
    fake_mega: FakeMega, cache: SessionCache, caplog: pytest.LogCaptureFixture
) -> None:
    """The same refusal as HTTP 200 with body code 401, whose message is in the error."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security")
    body = {"code": 401, "msg": f"token: {FAKE_AUTH_TOKEN} expired", "trace_id": "ab12" * 8}
    fake_mega.error_bodies["devices"] = [(200, body)]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(SessionRejectedError, match=r"token: \*\*\* expired"):
                await _api(session, cache).async_get_devices()
    assert fake_mega.login_calls == 1
    assert FAKE_AUTH_TOKEN not in caplog.text
    assert "ab12" * 8 in caplog.text


async def test_a_refused_new_session_without_login_is_no_cached_session(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """A call that may not log in keeps its own error, which starts no reauthentication."""
    _refuse_every_gtoken(fake_mega)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(NoCachedSessionError):
                await api.async_get_nick_name("eu", login=False)
    assert fake_mega.login_calls == 1


@pytest.mark.parametrize("how", ["force", "reauthenticate"])
async def test_an_asked_for_login_replaces_a_refused_new_session(
    fake_mega: FakeMega, cache: SessionCache, how: str
) -> None:
    fake_mega.devices = [_STATION]
    _refuse_every_gtoken(fake_mega)
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_login()
            with pytest.raises(SessionRejectedError):
                await api.async_get_devices()
            fake_mega.gateway_id = None
            if how == "force":
                await api.async_login(force=True)
            else:
                await api.async_reauthenticate(SYNTHETIC.password)
            assert len(await api.async_get_devices()) == 1
    assert fake_mega.login_calls == 2


@pytest.mark.parametrize(
    ("age", "logins"),
    [
        (const.UNTRIED_SESSION_SECONDS - 60, 1),
        (const.UNTRIED_SESSION_SECONDS + 60, 2),
        (-60, 1),
    ],
    ids=["within the window", "after the window", "clock set back"],
)
async def test_an_unused_session_is_renewed_once_the_window_is_over(
    fake_mega: FakeMega, age: float, logins: int
) -> None:
    """A session cached unused and refused later may have ended: one login again."""
    fake_mega.devices = [_STATION]
    store = MemoryStore()
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            cache = await _reloaded(store)
            await _api(session, cache).async_login()
            cache.cloud_session("eu")["untried_until"] -= age
            fake_mega.error_bodies["devices"] = [(401, {"code": 401, "msg": "expired"})]
            api = _api(session, cache)
            if logins == 1:
                with pytest.raises(SessionRejectedError):
                    await api.async_get_devices()
            else:
                assert len(await api.async_get_devices()) == 1
    assert fake_mega.login_calls == logins


async def test_an_accepted_call_ends_the_new_session_state(fake_mega: FakeMega) -> None:
    """After one accepted call, a refusal means the session ended: one login, also when a
    restarted client meets it."""
    fake_mega.devices = [_STATION]
    store = MemoryStore()
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            await _api(session, await _reloaded(store)).async_get_devices()
            cache = await _reloaded(store)
            assert "untried_until" not in cache.cloud_session("eu")
            fake_mega.error_bodies["devices"] = [(401, {"code": 401, "msg": "expired"})]
            assert len(await _api(session, cache).async_get_devices(refresh=True)) == 1
    assert fake_mega.login_calls == 2


class _SlowStore(MemoryStore):
    """Counts its saves; each waits for ``gate``, or raises ``error``."""

    def __init__(self) -> None:
        super().__init__()
        self.saves = 0
        self.gate = asyncio.Event()
        self.gate.set()
        self.error: Exception | None = None

    async def async_save(self, data: dict[str, Any]) -> None:
        self.saves += 1
        await self.gate.wait()
        if self.error is not None:
            raise self.error
        await super().async_save(data)

    def marked(self) -> bool:
        assert self.data is not None
        return "untried_until" in self.data["cloud"]["sessions"]["eu"]


async def test_the_end_of_the_new_session_state_is_saved_once(
    fake_mega: FakeMega, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Also when the accepted calls save nothing themselves: parallel first calls and later
    ones make one save, which none of them waits for, and a cancelled call loses nothing."""
    monkeypatch.setattr(const, "ACCEPTED_SESSION_SAVE_DELAY", 0.01)
    store = _SlowStore()
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, await _reloaded(store))
            await api.async_login()
            assert store.marked()
            store.saves = 0
            store.gate.clear()
            async with asyncio.timeout(5):
                await asyncio.gather(*(api.async_get_nick_name("eu") for _ in range(3)))
                while not store.saves:
                    await asyncio.sleep(0.01)
                await api.async_get_nick_name("eu")
                store.gate.set()
                while store.marked():
                    await asyncio.sleep(0.01)
            await api.async_get_nick_name("eu")
            await asyncio.sleep(0.03)
    assert store.saves == 1


async def test_a_failing_save_of_the_accepted_state_fails_no_call(
    fake_mega: FakeMega, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(const, "ACCEPTED_SESSION_SAVE_DELAY", 0.0)
    store = _SlowStore()
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, await _reloaded(store))
            await api.async_login()
            store.error = StorageError("disk full")
            await api.async_get_nick_name("eu")
            await asyncio.sleep(0.01)
    assert "session cache not saved: disk full" in caplog.text


async def test_a_call_that_saves_covers_the_accepted_state(fake_mega: FakeMega) -> None:
    """The device list's own save writes it; no second one follows."""
    fake_mega.devices = [_STATION]
    store = _SlowStore()
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            cache = await _reloaded(store)
            api = _api(session, cache)
            await api.async_login()
            store.saves = 0
            await api.async_get_devices()
    assert store.saves == 1
    assert not store.marked()
    assert not cache.cancel_scheduled_save()


async def test_a_new_session_another_client_ended_is_latched(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """As any other session, and its mark goes with it."""
    fake_mega.error_bodies["devices"] = [(401, {"code": 26084, "msg": "kicked out"})]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(SessionReplacedError):
                await api.async_get_devices()
    assert api.session_replaced
    assert fake_mega.login_calls == 1
    assert "untried_until" not in cache.cloud_session("eu")


async def test_a_call_refused_for_another_reason_leaves_the_session_new(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """Only an accepted call ends the state."""
    fake_mega.error_bodies["devices"] = [(200, {"code": 10000, "msg": "no"})]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(CloudApiError):
                await _api(session, cache).async_get_devices()
    assert "untried_until" in cache.cloud_session("eu")


@pytest.mark.parametrize("mark", ["soon", True, None, [1]])
async def test_an_odd_cached_mark_counts_as_none(
    fake_mega: FakeMega, cache: SessionCache, mark: object
) -> None:
    """A mark that is no number does not keep the cached session from being used."""
    fake_mega.devices = [_STATION]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            await _api(session, cache).async_login()
            cache.cloud_session("eu")["untried_until"] = mark
            assert len(await _api(session, cache).async_get_devices()) == 1
    assert fake_mega.login_calls == 1


async def test_a_new_key_exchange_keeps_the_new_session_state(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    """A re-key keeps the token, so a 401 after it is still the login's."""
    fake_mega.error_bodies["devices"] = [
        (463, {"code": 4404, "msg": "get identity error"}),
        (401, {"code": 401, "msg": "expired"}),
    ]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(SessionRejectedError):
                await _api(session, cache).async_get_devices()
    assert fake_mega.login_calls == 1


@pytest.mark.parametrize("refused", [False, True])
async def test_a_late_answer_on_the_earlier_session_says_nothing_of_the_new_one(
    fake_mega: FakeMega, cache: SessionCache, refused: bool
) -> None:
    """A call in flight while a login replaces its session: accepted, the new session is
    still untried; refused, it goes again on the new session without another login."""
    fake_mega.devices = [_STATION]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            await api.async_get_devices()
            fake_mega.slow["push"] = 0.1
            if refused:
                fake_mega.error_bodies["push"] = [(401, {"code": 401, "msg": "expired"})]
            call = asyncio.create_task(api.async_register_push_token("tok"))
            await asyncio.sleep(0.02)
            await api.async_login(force=True)
            assert not call.done()
            await call
    assert fake_mega.login_calls == 2
    assert ("untried_until" in cache.cloud_session("eu")) is not refused


# ── sessions cached by an earlier release ────────────────────────────────────


@pytest.mark.parametrize(("cached_id", "logins"), [(SYNTHETIC.account_id, 1), (OTHER_ID, 2)])
async def test_a_session_an_earlier_release_cached(
    fake_mega: FakeMega, cached_id: str, logins: int
) -> None:
    """It holds one id and no mark. The right id goes on without a login; the other one is
    refused and one login brings the right one."""
    fake_mega.login_data["ap_cloud_user_id"] = OTHER_ID
    fake_mega.devices = [_STATION]
    store = MemoryStore()
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            cache = await _reloaded(store)
            await _api(session, cache).async_login()
            cached: dict[str, Any] = cache.cloud_session("eu")
            del cached["untried_until"]
            cached["user_id"] = cached_id
            await cache.async_save()
            api = _api(session, await _reloaded(store))
            await api.async_login()
            assert fake_mega.login_calls == 1
            assert len(await api.async_get_devices()) == 1
    assert fake_mega.login_calls == logins
    assert api.user_id == SYNTHETIC.account_id


# ── what a refusal shows ─────────────────────────────────────────────────────


@pytest.mark.parametrize("two_step", [False, True], ids=["session token", "pending token"])
async def test_the_wire_dump_shows_no_token_a_refusal_quotes(
    fake_mega: FakeMega, cache: SessionCache, caplog: pytest.LogCaptureFixture, two_step: bool
) -> None:
    """The gateway quotes the token of the refused request; codes and ``trace_id`` stay."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security")
    trace = "ab12" * 8
    token = FAKE_PENDING_TOKEN if two_step else FAKE_AUTH_TOKEN
    refusal = {"code": 401, "msg": f"token: {token}", "data": [token], "trace_id": trace}
    set_wire_logging(True)
    try:
        with aioresponses() as mock:
            fake_mega.install(mock)
            async with aiohttp.ClientSession() as session:
                api = _api(session, cache)
                if two_step:
                    fake_mega.two_step = {"eu"}
                    with pytest.raises(LoginChallengeError):
                        await api.async_login()
                    fake_mega.error_bodies["login"] = [(401, refusal)]
                    with pytest.raises(EufySecurityError):
                        await api.async_login(verify_code="123456")
                else:
                    fake_mega.error_bodies["devices"] = [(401, refusal)]
                    with pytest.raises(SessionRejectedError):
                        await api.async_get_devices()
    finally:
        set_wire_logging(False)
    dumped = [
        r.getMessage()
        for r in caplog.records
        if r.name == "eufy_home_security.wire.cloud" and "HTTP 401 body" in r.getMessage()
    ]
    assert len(dumped) == 1
    assert '"code": 401' in dumped[0]
    assert trace in dumped[0]
    assert token not in caplog.text


async def test_the_wire_dump_of_an_accepted_get_is_masked_by_key(
    cache: SessionCache, caplog: pytest.LogCaptureFixture
) -> None:
    """An answer the cloud sends in clear, and a page instead of JSON."""
    url = "https://example.test/x"
    set_wire_logging(True)
    try:
        with aioresponses() as mock:
            mock.get(url, body='{"code": 0, "data": {"auth_token": "abcdefgh", "step": 7}}')
            mock.get(url, status=502, body=f"<p>{FAKE_AUTH_TOKEN}</p>")
            async with aiohttp.ClientSession() as session:
                api = _api(session, cache)
                await api._get(url, "/x", {})
                await api._get(url, "/x", {})
    finally:
        set_wire_logging(False)
    lines = [r.getMessage() for r in caplog.records if r.name == "eufy_home_security.wire.cloud"]
    assert lines == [
        '← /x HTTP 200 body {"code": 0, "data": {"auth_token": "********", "step": 7}}',
        "← /x HTTP 502 body <p>***</p>",
    ]


@pytest.mark.parametrize("method", ["get", "post"])
async def test_a_failed_requests_log_line_shows_no_header(
    cache: SessionCache, caplog: pytest.LogCaptureFixture, method: str
) -> None:
    """aiohttp's error for a malformed answer holds the request's headers."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.cloud.api")
    url = "https://example.test/x"
    headers = {"x-auth-token": FAKE_AUTH_TOKEN}
    info = aiohttp.RequestInfo(URL(url), method, CIMultiDictProxy(CIMultiDict(headers)), URL(url))
    error = aiohttp.ClientResponseError(info, (), status=400, message="bad answer")
    with aioresponses() as mock:
        mock.add(url, method.upper(), exception=error)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            request = (
                api._get(url, "/x", headers)
                if method == "get"
                else api._post(url, "/x", headers, "", shown={})
            )
            with pytest.raises(CommunicationError, match="bad answer"):
                await request
    assert "ClientResponseError: 400" in caplog.text
    assert FAKE_AUTH_TOKEN not in caplog.text


async def test_another_refusals_error_names_no_token(
    fake_mega: FakeMega, cache: SessionCache
) -> None:
    fake_mega.error_bodies["devices"] = [(200, {"code": 10000, "msg": f"bad {FAKE_AUTH_TOKEN}"})]
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            with pytest.raises(CloudApiError) as caught:
                await _api(session, cache).async_get_devices()
    assert caught.value.message == "bad ***"


def test_the_window_is_not_shorter_than_the_login_budgets() -> None:
    """A refused session never spends a login the budget window still counts."""
    assert const.UNTRIED_SESSION_SECONDS >= const.LOGIN_BUDGET_WINDOW_SECONDS


_HEX32 = "6b1fab9cdacd456aaa9ea00463874c6e"


def test_only_a_trace_id_keeps_the_form_of_one() -> None:
    body = {"code": 1, "msg": _HEX32, "detail": {"why": _HEX32}, "trace_id": _HEX32}
    assert json.loads(str(Answer(body))) == {
        "code": 1,
        "msg": "***",
        "detail": {"why": "***"},
        "trace_id": _HEX32,
    }


def test_a_data_text_that_starts_with_a_token_keeps_its_words() -> None:
    body = {"code": 1, "data": f"{FAKE_AUTH_TOKEN} is not valid"}
    assert json.loads(str(Answer(body)))["data"] == "*** is not valid"


async def test_nothing_is_masked_with_the_wire_logger_off(
    cache: SessionCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    rendered: list[str] = []

    def show(self: Answer) -> str:
        rendered.append("x")
        return ""

    monkeypatch.setattr(Answer, "__str__", show)
    url = "https://example.test/x"
    with aioresponses() as mock:
        mock.get(url, body="{}")
        mock.post(url, body="{}")
        async with aiohttp.ClientSession() as session:
            await _api(session, cache)._get(url, "/x", {})
            await _api(session, cache)._post(url, "/x", {}, "", shown={})
    assert rendered == []


async def test_a_challenge_answers_log_line_masks_the_login_id(
    fake_mega: FakeMega, cache: SessionCache, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.cloud.api")
    fake_mega.two_step = {"eu"}
    with aioresponses() as mock:
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as session:
            api = _api(session, cache)
            with pytest.raises(LoginChallengeError):
                await api.async_login()
            await api.async_login(verify_code="123456", login_id="quick-login")
    assert "answering the" in caplog.text
    assert "quick-login" not in caplog.text
