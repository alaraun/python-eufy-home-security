"""Redirected cloud requests over local TLS servers: the account's headers and body stay on
eufy's hosts, and a redirect inside them is followed as aiohttp follows it."""

from __future__ import annotations

import datetime
import socket
import ssl
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp import web
from aiohttp.abc import AbstractResolver, ResolveResult
from aioresponses import CallbackResult, aioresponses
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from eufy_home_security.cloud import const
from eufy_home_security.cloud._redirects import async_request
from eufy_home_security.cloud.api import EufyCloudApi
from eufy_home_security.exceptions import CommunicationError
from eufy_home_security.storage import MemoryStore, SessionCache
from eufy_home_security.testing import SYNTHETIC

from .conftest import FAKE_AUTH_TOKEN, FakeMega

HOST = const.mega_host("eu")
OTHER = const.cluster_host("house", "eu")
PICTURES = "pictures.eufylife.com"
FOREIGN = "storage.example.invalid"
JPEG = b"\xff\xd8jpeg"
PLAIN_PICTURE_HEADERS = {"app-name", "model-type"}

SERVICES = ("openapi", "passport", "house", "push", "devicerelation", "things", "ota")
CLOUD_HOSTS = sorted(
    {const.mega_host(r) for r in const.REGIONS}
    | {const.security_host(r) for r in const.REGIONS}
    | {const.cluster_host(s, r) for s in SERVICES for r in const.REGIONS}
    | {const.cluster_host(s, r, const.mega_host(r)) for s in SERVICES for r in const.REGIONS}
)


class Web:
    """Every host of the internet, on one local TLS and one plain server.

    ``answers`` maps ``scheme://host/path`` to the answer there (404 elsewhere); ``sent``
    records each request.
    """

    def __init__(self) -> None:
        self.answers: dict[str, Callable[[], web.Response]] = {}
        self.sent: list[dict[str, Any]] = []
        self.ports: dict[int, int] = {}

    def redirect(self, url: str, status: int, location: str | None, **headers: str) -> None:
        extra = headers if location is None else {"Location": location, **headers}
        self.answers[url] = lambda: web.Response(status=status, headers=extra)

    def serve(self, url: str, body: bytes = b'{"code":0}') -> None:
        self.answers[url] = lambda: web.Response(body=body)

    async def handle(self, request: web.Request) -> web.Response:
        self.sent.append(
            {
                "method": request.method,
                "url": f"{request.scheme}://{request.host}{request.raw_path}",
                "headers": {k.lower(): v for k, v in request.headers.items()},
                "body": await request.text(),
            }
        )
        answer = self.answers.get(f"{request.scheme}://{request.host}{request.path}")
        return answer() if answer else web.Response(status=404)

    def to(self, host: str) -> list[dict[str, Any]]:
        return [s for s in self.sent if s["url"].split("/")[2] == host]


class _Resolver(AbstractResolver):
    def __init__(self, ports: dict[int, int]) -> None:
        self._ports = ports

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        local = ResolveResult(
            hostname=host, host="127.0.0.1", port=self._ports[port], family=2, proto=0, flags=0
        )
        return [local]

    async def close(self) -> None:
        return None


@pytest.fixture(scope="module")
def server_tls(tmp_path_factory: pytest.TempPathFactory) -> ssl.SSLContext:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    pem: Path = tmp_path_factory.mktemp("tls") / "server.pem"
    pem.write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    return context


@pytest.fixture
async def net(server_tls: ssl.SSLContext) -> AsyncIterator[Web]:
    net = Web()
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", net.handle)
    runner = web.AppRunner(app)
    await runner.setup()
    for port, tls in ((443, server_tls), (80, None)):
        await web.TCPSite(runner, "127.0.0.1", 0, ssl_context=tls).start()
        net.ports[port] = runner.addresses[-1][1]
    yield net
    await runner.cleanup()


def _session(net: Web, **options: Any) -> aiohttp.ClientSession:
    connector = aiohttp.TCPConnector(resolver=_Resolver(net.ports), ssl=False)
    return aiohttp.ClientSession(connector=connector, **options)


async def _cloud(http: aiohttp.ClientSession) -> EufyCloudApi:
    """A cloud client on a cached session."""
    cache = SessionCache(MemoryStore(), SYNTHETIC.email)
    await cache.async_load()
    cache.cloud_session("eu").update(
        auth_token=FAKE_AUTH_TOKEN,
        key_ident="a" * 32,
        shared_key="11" * 32,
        user_id=SYNTHETIC.account_id,
    )
    return EufyCloudApi(http, cache, SYNTHETIC.email, None, region="eu")


# ── inside eufy: the requests aiohttp sends ─────────────────────────────────

START = f"https://{HOST}/start"
NEXT = {
    "relative": "next?a=1",
    "other host": f"https://{OTHER}/next",
    "no scheme": f"//{OTHER}/next",
}


def _redirects(net: Web, case: str) -> None:
    status, _, where = case.partition(" ")
    for host in (HOST, OTHER):
        net.serve(f"https://{host}/next")
    if where in NEXT:
        net.redirect(START, int(status), NEXT[where])
    elif where == "with a cookie":
        cookie = "c=1; Domain=eufy.com; Path=/"
        net.redirect(START, int(status), NEXT["other host"], **{"Set-Cookie": cookie})
    elif where == "there and back":
        net.redirect(START, int(status), f"https://{OTHER}/back")
        net.redirect(f"https://{OTHER}/back", int(status), f"https://{HOST}/next")
    elif where == "in an escaped query":
        net.redirect(START, int(status), "/next?sig=a%2fb%2Bc%20d")
    elif where == "in a URI header":
        net.redirect(START, int(status), None, URI="/next")
    elif where == "without a Location":
        net.redirect(START, int(status), None)
    elif where == "malformed":
        net.redirect(START, int(status), "https://[bad/next")
    elif where == "to ftp":
        net.redirect(START, int(status), f"ftp://{OTHER}/next")
    else:
        hops = {"in a loop": 0, "nine times": 9, "ten times": 10}[where]
        net.redirect(START, int(status), "/h1" if hops else "/start")
        for n in range(1, hops):
            net.redirect(f"https://{HOST}/h{n}", int(status), f"/h{n + 1}")
        net.serve(f"https://{HOST}/h{hops}")


@pytest.mark.parametrize("data", ["the body", None], ids=["POST", "GET"])
@pytest.mark.parametrize("requote", [True, False])
@pytest.mark.parametrize(
    "case",
    [f"{status} {where}" for status in (301, 302, 303, 307, 308) for where in NEXT]
    + [f"{status} there and back" for status in (302, 307)]
    + [f"{status} in a loop" for status in (302, 307)]
    + [
        "302 with a cookie",
        "302 in an escaped query",
        "302 in a URI header",
        "302 without a Location",
        "302 malformed",
        "302 to ftp",
        "302 nine times",
        "302 ten times",
        "300 relative",
    ],
)
async def test_a_redirect_inside_eufy_is_followed_as_aiohttp_follows_it(
    net: Web, case: str, data: str | None, requote: bool
) -> None:
    headers = {"x-auth-token": "t", "authorization": "t", "content-type": "application/json"}
    _redirects(net, case)
    outcomes = []
    for own in (True, False):
        net.sent.clear()
        async with _session(net, requote_redirect_url=requote) as http:
            if own:
                request: Any = async_request(http, START, headers, data=data)
            elif data is None:
                request = http.get(START, headers=headers)
            else:
                request = http.post(START, headers=headers, data=data)
            try:
                async with request as resp:
                    got = f"{resp.status} {await resp.text()}"
            except aiohttp.ClientError as err:
                got = f"{type(err).__name__} {err}"
        outcomes.append((got, list(net.sent)))
    assert outcomes[0] == outcomes[1]
    assert outcomes[0][1]


async def test_all_hops_share_one_timeout(net: Web, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(const, "HTTP_TIMEOUT_SECONDS", 5.0)
    net.redirect(START, 307, "/next")
    net.serve(f"https://{HOST}/next")
    seen: list[float] = []

    class Clock:
        now = 100.0

        def monotonic(self) -> float:
            self.now += 2.0
            return self.now

    monkeypatch.setattr("eufy_home_security.cloud._redirects.time", Clock())
    build = aiohttp.ClientTimeout

    def timeout(total: float) -> aiohttp.ClientTimeout:
        seen.append(total)
        return build(total=total)

    monkeypatch.setattr(aiohttp, "ClientTimeout", timeout)
    async with _session(net) as http:
        async with async_request(http, START, {}) as resp:
            assert resp.status == 200
        assert seen == [3.0, 1.0]
        net.redirect(f"https://{HOST}/next", 307, "/next")
        with pytest.raises(TimeoutError):
            async with async_request(http, START, {}):
                pass


# ── off eufy ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("host", CLOUD_HOSTS)
async def test_every_cloud_host_gets_a_redirected_call_whole(net: Web, host: str) -> None:
    net.redirect(f"https://{PICTURES}/start", 307, f"https://{host}/next")
    net.serve(f"https://{host}/next")
    async with (
        _session(net) as http,
        async_request(http, f"https://{PICTURES}/start", {"x-auth-token": "t"}, data="b") as resp,
    ):
        assert resp.status == 200
    ((method, body, token),) = [
        (s["method"], s["body"], s["headers"].get("x-auth-token")) for s in net.to(host)
    ]
    assert (method, body, token) == ("POST", "b", "t")


async def test_a_host_the_cloud_named_outside_eufys_domains_may_redirect_to_itself(
    net: Web,
) -> None:
    named = "mega-eu-pr.example.invalid"
    net.redirect(f"https://{named}/start", 307, f"https://{named}/next")
    net.serve(f"https://{named}/next")
    async with (
        _session(net) as http,
        async_request(http, f"https://{named}/start", {"x-auth-token": "t"}, data="b") as resp,
    ):
        assert resp.status == 200
    assert net.sent[1]["headers"]["x-auth-token"] == "t"


@pytest.mark.parametrize("status", [302, 307])
@pytest.mark.parametrize(
    "target",
    [f"https://{FOREIGN}", f"http://{FOREIGN}", f"http://{HOST}", "https://noteufy.com"],
)
async def test_a_signed_call_is_not_redirected_off_eufys_https_hosts(
    net: Web, target: str, status: int
) -> None:
    """The answer there (a refused token) must not end the session either."""
    net.redirect(f"https://{HOST}{const.MQTT_REGISTER_PATH}", status, f"{target}/x")
    net.answers[f"{target}/x"] = lambda: web.Response(status=401)
    async with _session(net) as http:
        api = await _cloud(http)
        with pytest.raises(CommunicationError, match=f"redirect to {target} not followed"):
            await api.async_register_iot("eu", login=False)
        assert api._cache.cloud_session("eu")["auth_token"] == FAKE_AUTH_TOKEN
    assert len(net.sent) == 1


async def test_a_signed_get_is_not_redirected_off_eufys_hosts(net: Web) -> None:
    net.redirect(START, 302, f"https://{FOREIGN}/x")
    net.serve(f"https://{FOREIGN}/x")
    async with _session(net) as http:
        with pytest.raises(CommunicationError, match=FOREIGN):
            await (await _cloud(http))._get(START, "/start", {"x-auth-token": "t"})
    assert not net.to(FOREIGN)


@pytest.mark.parametrize("endpoint", ["exchange", "login"])
async def test_a_login_redirected_off_eufy_keeps_the_password_and_its_budget_entry(
    fake_mega: FakeMega, endpoint: str
) -> None:
    """As for a login the network lost, whatever the other host says of the password."""
    cache = SessionCache(MemoryStore(), SYNTHETIC.email)
    await cache.async_load()
    cache.set_password(SYNTHETIC.password)
    elsewhere = f"https://{FOREIGN}/x"
    asked: list[object] = []

    def refuse(url: object, **_kwargs: Any) -> CallbackResult:
        asked.append(url)
        return CallbackResult(body=b'{"code":26006,"msg":"wrong password"}')

    with aioresponses() as mock:
        fake_mega.install(mock)
        fake_mega.status_once[endpoint] = (302, {"Location": elsewhere})
        mock.get(elsewhere, callback=refuse)
        async with aiohttp.ClientSession() as http:
            api = EufyCloudApi(http, cache, SYNTHETIC.email, None, region="eu")
            with pytest.raises(CommunicationError, match=FOREIGN):
                await api.async_login()
            assert (asked, cache.password) == ([], SYNTHETIC.password)
            assert api.cloud_status().logins_in_window == (1 if endpoint == "login" else 0)
            await api.async_login()  # the next one goes through on the kept password
    assert fake_mega.login_passwords[-1] == SYNTHETIC.password


async def test_a_picture_redirected_to_storage_is_fetched_without_credentials(net: Web) -> None:
    net.redirect(f"https://{PICTURES}/p", 302, f"https://{FOREIGN}/p?sig=a%2Bb")
    net.redirect(f"https://{FOREIGN}/p", 302, f"https://{PICTURES}/q")
    net.serve(f"https://{PICTURES}/q", JPEG)
    async with _session(net) as http:
        api = await _cloud(http)
        assert await api.async_fetch_picture(f"https://{PICTURES}/p") == JPEG
    first, storage, back = (s["headers"] for s in net.sent)
    assert first["x-auth-token"] == FAKE_AUTH_TOKEN
    assert first["gtoken"]
    assert net.sent[1]["url"].endswith("/p?sig=a%2Bb")
    for headers in (storage, back):  # what another host was sent once is not taken up again
        assert headers.keys() - first.keys() == set()
        assert first.keys() - headers.keys() == {"x-auth-token", "gtoken"}
        assert headers.keys() >= PLAIN_PICTURE_HEADERS


@pytest.mark.parametrize("host", [PICTURES, FOREIGN])
async def test_a_picture_redirected_to_plain_http_is_fetched_without_credentials(
    net: Web, host: str
) -> None:
    net.redirect(f"https://{PICTURES}/p", 302, f"http://{host}/p")
    net.redirect(f"http://{host}/p", 302, f"https://{PICTURES}/q")
    net.serve(f"https://{PICTURES}/q", JPEG)
    async with _session(net) as http:
        api = await _cloud(http)
        assert await api.async_fetch_picture(f"https://{PICTURES}/p") == JPEG
    first, plain, back = (s["headers"] for s in net.sent)
    assert first["x-auth-token"] == FAKE_AUTH_TOKEN
    for headers in (plain, back):
        assert first.keys() - headers.keys() == {"x-auth-token", "gtoken"}
        assert headers.keys() >= PLAIN_PICTURE_HEADERS


@pytest.mark.parametrize("requote", [True, False])
async def test_a_redirect_to_a_host_name_that_does_not_decode_is_one_off_eufy(
    net: Web, requote: bool
) -> None:
    odd = "xn--eufy-abc.com"
    net.redirect(f"https://{PICTURES}/p", 302, f"https://{odd}/p")
    net.serve(f"https://{odd}/p", JPEG)
    async with _session(net, requote_redirect_url=requote) as http:
        api = await _cloud(http)
        assert await api.async_fetch_picture(f"https://{PICTURES}/p") == JPEG
        assert "x-auth-token" not in net.to(odd)[0]["headers"]
        with pytest.raises(CommunicationError, match=f"redirect to https://{odd} not followed"):
            await api._get(f"https://{PICTURES}/p", "/p", {"x-auth-token": "t"})
    assert len(net.to(odd)) == 1


@pytest.mark.parametrize("requote", [True, False])
@pytest.mark.parametrize("host", [HOST, OTHER])
async def test_a_redirect_to_eufy_in_upper_case_is_followed(
    net: Web, host: str, requote: bool
) -> None:
    net.redirect(START, 307, f"https://{host.upper()}/next")
    async with (
        _session(net, requote_redirect_url=requote) as http,
        async_request(http, START, {"x-auth-token": "t"}, data="b"),
    ):
        pass
    assert [s["headers"]["x-auth-token"] for s in net.sent] == ["t", "t"]
