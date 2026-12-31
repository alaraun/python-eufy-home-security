"""An account with several login countries on a fake cloud, for the tests of changing them."""

from __future__ import annotations

import contextlib
import inspect
import json
import time
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import aiohttp
import pytest
from aioresponses import CallbackResult, aioresponses

from eufy_home_security import CountryRefusal, CountryStatus, EufySecurity
from eufy_home_security.cloud import const, crypto
from eufy_home_security.exceptions import EufySecurityError
from eufy_home_security.storage import MemoryStore
from eufy_home_security.testing import SYNTHETIC

from .conftest import FakeMega

HOMES = {"EE": "eu", "CH": "eu", "DE": "eu", "US": "us"}
SERIALS = {code: f"T8010P200009{n}001" for n, code in enumerate(HOMES)}
SHARED = "T8010P2000099001"
CODE = "123456"
H = 3600.0
# What a login with a country answers instead of a session: (HTTP status, body code).
_LOGIN_ANSWERS = {
    "login": (401, 401),
    "body": (200, 26502),
    "password": (200, int(const.CloudCode.EMAIL_OR_PASSWORD_ERROR)),
    "captcha": (200, int(const.CloudCode.LOGIN_NEED_CAPTCHA)),
}
# What every call on the session of a country answers.
_SESSION_ANSWERS = {
    "session": (401, 401),
    "taken over": (401, int(const.CloudCode.SESSION_REPLACED)),
}
REFUSED_AS = {
    "login": CountryRefusal.LOGIN,
    "body": CountryRefusal.LOGIN,
    "password": CountryRefusal.PASSWORD,
    "code": CountryRefusal.VERIFY_CODE,
    "captcha": CountryRefusal.CAPTCHA,
    "session": CountryRefusal.SESSION,
    "taken over": CountryRefusal.SESSION,
}
WAITS = {"login": 6 * H, "session": 6 * H}


def station(code: str) -> dict[str, Any]:
    return {"device_sn": SERIALS[code], "device_type": 0, "p2p_did": SYNTHETIC.did}


class Mega(FakeMega):
    """One station per country, one session per install id and cluster; ``answer`` names what
    a country's login or session gets: a key above, ``code``, or ``offline`` for none."""

    def __init__(self) -> None:
        super().__init__()
        self.one_session_per_install = True
        self.country_regions = dict(HOMES)
        self.country_devices = {code: [station(code)] for code in HOMES}
        self.answer: dict[str, str] = {}
        self.offline = False
        self.call_hook: Callable[[str], object] = lambda _endpoint: None
        """Called with the endpoint of each request before its delay; an awaitable it
        returns holds the request."""

    def _delayed(
        self, endpoint: str, callback: Callable[..., CallbackResult], region: str = ""
    ) -> Any:
        answer = super()._delayed(endpoint, callback, region)

        async def cb(url: str, **kwargs: Any) -> Any:
            if inspect.isawaitable(held := self.call_hook(endpoint)):
                await held
            return await answer(url, **kwargs)

        return cb

    def _gtoken_refusal(self, endpoint: str, headers: Mapping[str, str]) -> CallbackResult | None:
        if self.offline:
            raise aiohttp.ClientConnectionError("down")
        ab = self._token_ab.get(headers.get("x-auth-token", ""))
        if (refusal := _SESSION_ANSWERS.get(self.answer.get(ab or "", ""))) is not None:
            return CallbackResult(status=refusal[0], body=json.dumps({"code": refusal[1]}))
        return super()._gtoken_refusal(endpoint, headers)

    def _login(self, url: str, *, region: str = "", **kwargs: Any) -> CallbackResult:
        payload = self._decrypt_body(kwargs)
        how = self.answer.get(str(payload["ab"]), "")
        self.two_step = {region} if how == "code" else set()
        if (refusal := _LOGIN_ANSWERS.get(how)) is not None:
            self.error_bodies["login"] = [(refusal[0], {"code": refusal[1], "msg": "no"})]
        return super()._login(url, region=region, **kwargs)

    @property
    def abs(self) -> list[str]:
        """The country of each login received."""
        return [payload["ab"] for name, payload in self.calls if name == "login"]


@dataclass
class Run:
    """What one start of a client saw: a login, then a discovery."""

    eufy: EufySecurity
    error: EufySecurityError | None = None

    @property
    def scopes(self) -> list[str]:
        return self.eufy.cloud.login_scopes()

    @property
    def listed(self) -> set[str]:
        return {code for code, serial in SERIALS.items() if serial in self.eufy.listed_devices}

    @property
    def waiting(self) -> Mapping[str, CountryStatus]:
        return self.eufy.cloud.cloud_status().countries_waiting


class Account:
    """An account on one store, started again and again as Home Assistant starts it."""

    def __init__(self, mega: Mega, http: aiohttp.ClientSession) -> None:
        self.mega, self.http, self.store = mega, http, MemoryStore()

    def client(self, countries: Sequence[str], password: str | None = None) -> EufySecurity:
        return EufySecurity(
            self.http, SYNTHETIC.email, password, store=self.store, country=countries
        )

    async def start(self, *countries: str, rescan: bool = False) -> Run:
        """The login and the discovery of a client; a login's error is kept, as Home
        Assistant goes on from the cache then."""
        run = Run(self.client(countries))
        try:
            await run.eufy.async_login()
        except EufySecurityError as err:
            run.error = err
        await run.eufy.async_discover(rescan_regions=rescan)
        return run

    async def set_up(self, *countries: str) -> None:
        """A first login and list, whose logins have left the budget window."""
        first = self.client(countries, SYNTHETIC.password)
        await first.async_login()
        await first.async_discover()
        await first.async_close()
        self.forget_logins()

    def forget_logins(self) -> None:
        self.doc["throttle"].pop("logins", None)
        self.mega.calls.clear()
        self.mega.code_requests.clear()

    @property
    def doc(self) -> dict[str, Any]:
        assert self.store.data is not None
        return self.store.data

    @property
    def cloud(self) -> dict[str, Any]:
        cloud = self.doc["cloud"]
        assert isinstance(cloud, dict)
        return cloud

    @property
    def sessions(self) -> dict[str, str]:
        """The country of each stored session by scope."""
        return {s: v["ab"] for s, v in self.cloud["sessions"].items() if v.get("auth_token")}

    def end_session(self, code: str, how: str) -> None:
        """End the stored session of ``code``: past its expiry, or by eufy unknown to the store."""
        scope = next(s for s, ab in self.sessions.items() if ab == code)
        session = self.cloud["sessions"][scope]
        if how == "lapsed":
            session["expires_at"] = time.time() - 1
            return
        tokens = self.mega._install_token
        for key in [k for k, token in tokens.items() if token == session["auth_token"]]:
            del tokens[key]


@contextlib.asynccontextmanager
async def country_account(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Account]:
    """An account on a fake cloud where each country lists its own station."""
    mega = Mega()
    monkeypatch.setattr(
        crypto, "LOGIN_SERVER_PUBLIC_KEY", crypto.public_key_hex(mega.login_server_key)
    )
    async with aiohttp.ClientSession() as http:
        with aioresponses() as mock:
            mega.install(mock)
            yield Account(mega, http)


def scopes_of(countries: Sequence[str]) -> list[str]:
    main, *extras = countries
    return [HOMES[main], *(f"{HOMES[code]}:{code}" for code in extras)]
