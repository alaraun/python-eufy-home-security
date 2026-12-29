"""A synthetic MegaCrypto server for the cloud tests.

Every fixture is built by encrypting synthetic plaintext with a freshly generated
server key pair — no captured ciphertext, no real identifiers. :class:`FakeMega`
registers aioresponses callbacks that speak the real envelope: it decrypts the
client's key-exchange public key, runs the same ECDH, and encrypts its replies
under the derived shared key, exactly as the live gateway does.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
import inspect
import json
import re
from collections.abc import Callable, Mapping
from typing import Any, cast

import aiohttp
import pytest
from aioresponses import CallbackResult
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from yarl import URL

# aioresponses 0.7.9 builds a ClientResponse without the `stream_writer` argument
# that aiohttp 3.14 made a required keyword-only. Give it a default so the pinned
# pair works together; harmless once aioresponses catches up.
if "stream_writer" in inspect.signature(aiohttp.ClientResponse.__init__).parameters:
    _orig_response_init = aiohttp.ClientResponse.__init__

    class _StubStreamWriter:
        output_size = 0

    def _patched_response_init(
        self: Any, *args: Any, stream_writer: Any = None, **kwargs: Any
    ) -> None:
        writer = stream_writer or _StubStreamWriter()
        _orig_response_init(self, *args, stream_writer=cast(Any, writer), **kwargs)

    aiohttp.ClientResponse.__init__ = _patched_response_init  # type: ignore[method-assign]

from eufy_home_security.cloud import const, crypto
from eufy_home_security.storage import MemoryStore, SessionCache
from eufy_home_security.testing import SYNTHETIC

FAKE_OWNER_ID = "fedcba9876543210fedcba9876543210fedcba98"
FAKE_AUTH_TOKEN = "auth-token-0123456789abcdef"
FAKE_PENDING_TOKEN = "pending-token-0123456789"
FAKE_ECC_KEY = "ab" * 32

MEGA_REALM = "mega"
SECURITY_REALM = "security"
_REALMS = {const.MEGA_PRESET_KEY: MEGA_REALM, const.SECURITY_PRESET_KEY: SECURITY_REALM}
# The arming-group paths on the security host, by the endpoint name calls record.
ARMING_ENDPOINTS = {
    path: path.rsplit("/", 1)[-1]
    for path in (
        const.ARMING_GROUPS_PATH,
        const.ARMING_GROUP_ADD_PATH,
        const.ARMING_GROUP_UPDATE_PATH,
        const.ARMING_GROUP_DELETE_PATH,
        const.ARMING_GROUP_ACTIVATE_PATH,
        const.ARMING_GROUP_LOGS_PATH,
    )
}
# The body code the fake answers a request the gateway would refuse for its headers.
FAKE_MALFORMED_CODE = 999_001


def _url(host: str, path: str) -> str:
    return f"https://{host}{path}"


class FakeMega:
    """Stateful fake of both MegaCrypto realms, driven by aioresponses callbacks.

    It answers on every region's hosts with one account; ``devices`` are listed by
    ``region``'s cluster, ``region_devices`` by the others (none when absent).
    """

    def __init__(self, region: str = "eu") -> None:
        self.region = region
        self.region_devices: dict[str, list[dict[str, Any]]] = {}
        # Region -> the challenge code its logins answer with instead of ``login_code``.
        self.region_login_code: dict[str, int] = {}
        # (endpoint, region) of every request, in order.
        self.region_calls: list[tuple[str, str]] = []
        self._server_key = ec.generate_private_key(ec.SECP256R1())
        # Realm -> key_ident -> shared_key hex: each realm knows only its own identities.
        self._shared: dict[str, dict[str, str]] = {MEGA_REALM: {}, SECURITY_REALM: {}}
        # (endpoint, problem) of each request refused for a wrong realm or header set.
        self.refused: list[tuple[str, str]] = []
        self.calls: list[tuple[str, dict[str, Any]]] = []
        # Test-controlled behaviour:
        self.login_code = 0
        self.login_data: dict[str, Any] = {
            "auth_token": FAKE_AUTH_TOKEN,
            "ap_cloud_user_id": SYNTHETIC.account_id,
            "user_id": SYNTHETIC.account_id,
            "mega_domain": f"mega-{region}-pr.eufy.com",
        }
        # The account id the gateway checks ``gtoken`` against; None: the login answer's.
        self.gateway_id: str | None = None
        self.login_extra: dict[str, Any] = {}
        # Regions whose login without a verify_code answers code 0 with ``fa_info.step`` 26052.
        self.two_step: set[str] = set()
        # (HTTP status, JSON body) a login carrying a ``verify_code`` answers with
        # instead of success.
        self.answer_error: tuple[int, dict[str, Any]] | None = None
        # The auth token of each ``sendmsg/verify_code`` request, with its body.
        self.code_requests: list[tuple[str, dict[str, Any]]] = []
        self.devices: list[dict[str, Any]] = []
        # get_things_list: the thing descriptions the fake knows; a request is answered
        # with those whose ``profile.product_code`` it names (unknown codes omitted).
        self.things: list[dict[str, Any]] = []
        # Endpoint ("devices", "ciphers", "push", "exchange") -> a body code its next call
        # answers with instead of success, e.g. {"devices": 401}.
        self.code_once: dict[str, int] = {}
        # Endpoint -> the raw decrypted ``data`` its success carries instead of the default.
        self.data_override: dict[str, Any] = {}
        # Endpoint -> a function of the shared key returning the raw body its next call
        # answers with (malformed-response tests).
        self.body_once: dict[str, Callable[[str], str]] = {}
        # Endpoint -> (HTTP status, headers) its next call answers with.
        self.status_once: dict[str, tuple[int, dict[str, str]]] = {}
        # Endpoint -> (HTTP status, JSON body) each of its next calls answers with, in
        # order (the gateway's non-200 answers carry a body code, e.g. 463 / 4404).
        self.error_bodies: dict[str, list[tuple[int, dict[str, Any]]]] = {}
        # Seconds every reply is delayed, so concurrent calls really interleave (a
        # synchronous callback completes a mocked request without yielding).
        self.latency = 0.0
        # Endpoint ("login", "devices", "push" …) -> a delay overriding ``latency``.
        self.slow: dict[str, float] = {}
        self.cipher_objects: list[dict[str, Any]] | None = None
        # (device_sn, type) -> the public key hex app/public_key/query answers.
        self.lock_public_keys: dict[tuple[str, int], str] = {}
        # get_house_list's house_infos, and each house id's own device list, both on
        # ``region``'s cluster only.
        self.houses: list[dict[str, Any]] = []
        self.house_devices: dict[str, list[dict[str, Any]]] = {}
        # The security realm's get_hub_list / get_devs_list entries.
        self.security_stations: list[dict[str, Any]] = []
        self.security_devices: list[dict[str, Any]] = []
        # Arming-group endpoint ("guard_list", "add_guard" …) -> its answer's data (None:
        # a bare success).
        self.arming_data: dict[str, Any] = {}
        # "house_invites" / "device_invites" -> the answer's data (default: an empty list).
        self.invite_data: dict[str, Any] = {}
        # Endpoint -> the request headers of each call, in order.
        self.headers: dict[str, list[dict[str, str]]] = {}
        self.dsk_objects: list[dict[str, Any]] | None = None
        # get_rom_version: None → the OTA "up to date" error object (code 20004 in data);
        # a dict → returned as the offered version's record.
        self.rom_version_data: dict[str, Any] | None = None
        # app/mqtt/register/iot: the decrypted ``data`` of its answer (None: a bare success).
        self.mqtt_answer: dict[str, Any] | None = None
        self.captcha = {"captcha_id": "cap-123", "item": "aGVsbG8="}
        # The decrypted body of each passport/generate/captcha request, in order.
        self.captcha_bodies: list[dict[str, Any]] = []
        # get_client_real_code's ``ab_code`` (the caller's IP country); "" names none.
        self.client_country = ""
        # estimate_domain: country -> the region whose mega- domain it answers; any other
        # country gets a non-mega domain, as live.
        self.country_regions: dict[str, str] = {}
        # get_profile's ``data`` (the account's profile; a nickname only when set).
        self.profile: dict[str, Any] = {"user_id": SYNTHETIC.account_id}
        # The ``ab`` of the last successful login per region (get_last_login_code).
        self.last_login_ab: dict[str, str] = {}
        # Login ``ab`` -> the devices only a session made with it lists (its own token).
        self.country_devices: dict[str, list[dict[str, Any]]] = {}
        self._token_ab: dict[str, str] = {}
        # One session per (region, openudid), as live: a login ends the earlier session of
        # its install id on that cluster, whose token then answers HTTP 401.
        self.one_session_per_install = False
        self._install_token: dict[tuple[str, str], str] = {}
        self._login_calls = 0
        # passport/validate_email: the ``enc_text`` its answer's data carries (None: none).
        self.enc_text: str | None = None
        # The account password a login must wrap (its SHA-256 when ``enc_text`` is
        # "sha2"); None takes any. Another one answers 26006, as a wrong password.
        self.account_password: str | None = None
        # The login server's key pair: the client wraps the password against its public
        # half (the ``fake_mega`` fixture installs it), so the fake can read the wrap.
        self.login_server_key = ec.generate_private_key(ec.SECP256R1())
        # The text each login wrapped, unwrapped by the fake, in order.
        self.login_passwords: list[str] = []
        # estimate_domain: country -> the domain it answers, ahead of ``country_regions``.
        self.country_domains: dict[str, str] = {}

    # ── registration on an aioresponses mock ─────────────────────────────────

    def _delayed(
        self, endpoint: str, callback: Callable[..., CallbackResult], region: str = ""
    ) -> Any:
        async def cb(url: str, **kwargs: Any) -> CallbackResult:
            self.region_calls.append((endpoint, region))
            if delay := self.slow.get(endpoint, self.latency):
                await asyncio.sleep(delay)
            return self._gtoken_refusal(endpoint, kwargs["headers"]) or callback(url, **kwargs)

        return cb

    @property
    def gateway_user_id(self) -> str:
        """The account id the gateway holds for the login's token."""
        if self.gateway_id is not None:
            return self.gateway_id
        return str(self.login_data.get("user_id") or self.login_data.get("ap_cloud_user_id"))

    def _gtoken_refusal(self, endpoint: str, headers: Mapping[str, str]) -> CallbackResult | None:
        """HTTP 401 for a request whose token comes without the MD5 of its account's user
        id in ``gtoken``; the message quotes the token, as reported. None to serve it."""
        token = headers.get("x-auth-token")
        if token is None or headers.get("gtoken") == crypto.gtoken(self.gateway_user_id):
            return None
        self.refused.append((endpoint, "gtoken is not of the user id"))
        body = {"code": 401, "msg": f"token: {token}, gtoken not equal userid error"}
        return CallbackResult(status=401, body=json.dumps(body))

    def logins_in(self, region: str) -> int:
        """Login requests ``region``'s cluster received."""
        return sum(1 for endpoint, r in self.region_calls if endpoint == "login" and r == region)

    def install(self, mock: Any) -> None:
        for region in const.REGIONS:
            self._install_region(mock, region)

    def _install_region(self, mock: Any, region: str) -> None:
        openapi = const.cluster_host("openapi", region)
        passport = const.cluster_host("passport", region)
        house = const.cluster_host("house", region)
        push = const.cluster_host("push", region)
        sec = const.security_host(region)
        mock.post(
            _url(openapi, const.KEY_EXCHANGE_PATH),
            callback=self._delayed("exchange", self._exchange(const.MEGA_PRESET_KEY), region),
            repeat=True,
        )
        mock.post(
            _url(sec, const.SECURITY_KEY_EXCHANGE_PATH),
            callback=self._delayed("exchange", self._exchange(const.SECURITY_PRESET_KEY), region),
            repeat=True,
        )
        mock.post(
            _url(passport, const.LOGIN_PATH),
            callback=self._delayed("login", functools.partial(self._login, region=region), region),
            repeat=True,
        )
        mock.post(
            _url(passport, const.VALIDATE_EMAIL_PATH),
            callback=self._delayed("validate_email", self._validate_email, region),
            repeat=True,
        )
        mock.post(
            _url(passport, const.CAPTCHA_PATH),
            callback=self._delayed("captcha", self._captcha, region),
            repeat=True,
        )
        mock.post(
            _url(passport, const.CLIENT_COUNTRY_PATH),
            callback=self._delayed("client_country", self._client_country, region),
            repeat=True,
        )
        mock.post(
            _url(passport, const.PROFILE_PATH),
            callback=self._delayed("profile", self._profile, region),
            repeat=True,
        )
        mock.post(
            _url(passport, const.LAST_LOGIN_CODE_PATH),
            callback=self._delayed(
                "last_login_code", functools.partial(self._last_login_code, region=region), region
            ),
            repeat=True,
        )
        mock.post(
            _url(const.mega_host(region), const.ESTIMATE_DOMAIN_PATH),
            callback=self._delayed("estimate_domain", self._estimate_domain, region),
            repeat=True,
        )
        mock.post(
            _url(house, const.DEVICES_PATH),
            callback=self._delayed(
                "devices", functools.partial(self._device_list, region=region), region
            ),
            repeat=True,
        )
        mock.post(
            _url(house, const.HOUSES_PATH),
            callback=self._delayed(
                "houses", functools.partial(self._house_list, region=region), region
            ),
            repeat=True,
        )
        relation = const.cluster_host("devicerelation", region)
        for host, path, endpoint in (
            (house, const.HOUSE_INVITE_ACCEPT_PATH, "accept_house_invite"),
            (relation, const.DEVICE_INVITE_ACCEPT_PATH, "accept_device_invite"),
        ):
            mock.post(
                _url(host, path),
                callback=self._delayed(
                    endpoint, functools.partial(self._invite_accept, endpoint=endpoint), region
                ),
                repeat=True,
            )
        for host, path, endpoint in (
            (house, const.HOUSE_INVITES_PATH, "house_invites"),
            (relation, const.DEVICE_INVITES_PATH, "device_invites"),
        ):
            mock.post(
                _url(host, path),
                callback=self._delayed(
                    endpoint, functools.partial(self._invite_list, endpoint=endpoint), region
                ),
                repeat=True,
            )
        for path, endpoint in (
            (const.SECURITY_STATIONS_PATH, "security_stations"),
            (const.SECURITY_DEVICES_PATH, "security_devices"),
        ):
            mock.post(
                _url(sec, path),
                callback=self._delayed(
                    endpoint, functools.partial(self._security_list, endpoint=endpoint), region
                ),
                repeat=True,
            )
        mock.post(
            _url(sec, const.CIPHERS_PATH),
            callback=self._delayed("ciphers", self._get_ciphers, region),
            repeat=True,
        )
        for path, endpoint in ARMING_ENDPOINTS.items():
            mock.post(
                _url(sec, path),
                callback=self._delayed(
                    endpoint, functools.partial(self._arming, endpoint=endpoint), region
                ),
                repeat=True,
            )
        # app/public_key/query: a signed GET, answered from ``lock_public_keys``.
        mock.get(
            re.compile(re.escape(_url(sec, const.LOCK_PUBLIC_KEY_PATH)) + r"\?.*"),
            callback=self._delayed("public_key", self._public_key, region),
            repeat=True,
        )
        # get_faces_by_ids: a security-realm call answered from ``arming_data["faces"]``.
        mock.post(
            _url(sec, const.FACES_BY_IDS_PATH),
            callback=self._delayed(
                "faces", functools.partial(self._arming, endpoint="faces"), region
            ),
            repeat=True,
        )
        mock.post(
            _url(const.cluster_host("devicerelation", region), const.DSK_KEYS_PATH),
            callback=self._delayed("dsk", self._get_dsk, region),
            repeat=True,
        )
        mock.post(
            _url(push, const.PUSH_TOKEN_PATH),
            callback=self._delayed("push", self._push_token, region),
            repeat=True,
        )
        mock.post(
            _url(push, const.SEND_VERIFY_CODE_PATH),
            callback=self._delayed("sendmsg", self._send_verify_code, region),
            repeat=True,
        )
        mock.post(
            _url(const.cluster_host("ota", region), const.OTA_ROM_PATH),
            callback=self._delayed("ota", self._get_rom_version, region),
            repeat=True,
        )
        mock.post(
            _url(const.cluster_host("things", region), const.THINGS_PATH),
            callback=self._delayed("things", self._things, region),
            repeat=True,
        )
        self.install_mqtt_register(mock, const.mega_host(region), region)

    def install_domain(self, mock: Any, domain: str, label: str) -> None:
        """Answer the account check and the login on ``domain``'s passport host (a
        ``mega-`` domain), recorded in ``region_calls`` under ``label``."""
        passport = const.cluster_host("passport", "eu", domain)
        mock.post(
            _url(passport, const.VALIDATE_EMAIL_PATH),
            callback=self._delayed("validate_email", self._validate_email, label),
            repeat=True,
        )
        mock.post(
            _url(passport, const.LOGIN_PATH),
            callback=self._delayed("login", functools.partial(self._login, region=label), label),
            repeat=True,
        )

    def install_mqtt_register(self, mock: Any, host: str, region: str) -> None:
        """Answer ``app/mqtt/register/iot`` on ``host`` (a cluster's ``mega-`` domain)."""
        mock.post(
            _url(host, const.MQTT_REGISTER_PATH),
            callback=self._delayed(
                "mqtt_register", functools.partial(self._mqtt_register, host=host), region
            ),
            repeat=True,
        )

    @property
    def login_calls(self) -> int:
        return self._login_calls

    @property
    def things_calls(self) -> int:
        return sum(1 for name, _ in self.calls if name == "things")

    # ── helpers ──────────────────────────────────────────────────────────────

    def _ident(self, kwargs: dict[str, Any]) -> str:
        return str(kwargs["headers"]["x-key-ident"])

    def _shared_for(self, kwargs: dict[str, Any], realm: str = MEGA_REALM) -> str:
        return self._shared[realm][self._ident(kwargs)]

    def _decrypt_body(self, kwargs: dict[str, Any], realm: str = MEGA_REALM) -> dict[str, Any]:
        raw = kwargs["data"]
        text = raw.decode() if isinstance(raw, bytes) else str(raw)
        obj = json.loads(crypto.body_decrypt(text, self._shared_for(kwargs, realm)))
        assert isinstance(obj, Mapping)
        return dict(obj)

    def _refuse(self, endpoint: str, problem: str) -> CallbackResult:
        self.refused.append((endpoint, problem))
        body = {"code": FAKE_MALFORMED_CODE, "msg": f"fake gateway: {problem}"}
        return CallbackResult(status=200, body=json.dumps(body))

    def _security_refusal(
        self, endpoint: str, kwargs: dict[str, Any], *, category: bool
    ) -> CallbackResult | None:
        """The security realm's answer to a request it does not serve, None to serve it.

        An identity of the other realm answers code 463 (docs/protocol/cloud.md); every
        request needs the session's token (its ``gtoken``: :meth:`_gtoken_refusal`); the
        exchange is sent without ``category``, the calls on its identity with it.
        """
        headers = kwargs["headers"]
        if category and self._ident(kwargs) not in self._shared[SECURITY_REALM]:
            self.refused.append((endpoint, "identity of another realm"))
            need = int(const.CloudCode.NEED_EXCHANGED_KEY)
            return CallbackResult(status=200, body=json.dumps({"code": need, "msg": "error"}))
        if not headers.get("x-auth-token"):
            return self._refuse(endpoint, "no auth token")
        if category and headers.get("category") != const.CATEGORY:
            return self._refuse(endpoint, "no category")
        if not category and "category" in headers:
            return self._refuse(endpoint, "a category on the key exchange")
        return None

    def _failure_once(
        self, endpoint: str, kwargs: dict[str, Any], realm: str = MEGA_REALM
    ) -> CallbackResult | None:
        if queued := self.error_bodies.get(endpoint):
            status_code, error_body = queued.pop(0)
            return CallbackResult(status=status_code, body=json.dumps(error_body))
        if (status := self.status_once.pop(endpoint, None)) is not None:
            return CallbackResult(status=status[0], headers=status[1], body="")
        if (body := self.body_once.pop(endpoint, None)) is not None:
            return CallbackResult(status=200, body=body(self._shared_for(kwargs, realm)))
        code = self.code_once.pop(endpoint, None)
        if code is None:
            return None
        return CallbackResult(status=200, body=json.dumps({"code": code, "msg": "error"}))

    def _reply(self, shared: str, code: int, data: Any, **extra: Any) -> CallbackResult:
        body: dict[str, Any] = {"code": code, "msg": "ok" if code == 0 else "error", **extra}
        if data is not None:
            body["data"] = crypto.body_encrypt(json.dumps(data), shared)
        return CallbackResult(status=200, body=json.dumps(body))

    # ── endpoint callbacks ───────────────────────────────────────────────────

    def _exchange(self, preset: str) -> Any:
        realm = _REALMS[preset]

        def cb(url: str, **kwargs: Any) -> CallbackResult:
            if realm == SECURITY_REALM and (
                refused := self._security_refusal("exchange", kwargs, category=False)
            ):
                return refused
            if failure := self._failure_once("exchange", kwargs):
                return failure
            body = json.loads(kwargs["data"])
            client_pub = crypto.preset_decrypt(body["client_public_key"], preset)
            client_key = crypto.load_public_key(client_pub)
            shared = self._server_key.exchange(ec.ECDH(), client_key).hex()
            self._shared[realm][self._ident(kwargs)] = shared
            server_pub = crypto.public_key_hex(self._server_key)
            data = {"server_public_key": crypto.preset_encrypt(server_pub, preset)}
            return CallbackResult(status=200, body=json.dumps({"code": 0, "data": data}))

        return cb

    def _unwrap_password(self, payload: Mapping[str, Any]) -> str | None:
        """The text a login wrapped: ECDH with the login server key, AES-CBC with the
        secret as key and its first 16 bytes as IV, PKCS7 at 256 bits; None when it was
        wrapped against another key (a fake built outside the ``fake_mega`` fixture)."""
        client = crypto.load_public_key(str(payload["client_secret_info"]["public_key"]))
        secret = self.login_server_key.exchange(ec.ECDH(), client)
        decryptor = Cipher(algorithms.AES(secret), modes.CBC(secret[:16])).decryptor()
        padded = decryptor.update(base64.b64decode(payload["password"])) + decryptor.finalize()
        unpadder = padding.PKCS7(256).unpadder()
        try:
            return (unpadder.update(padded) + unpadder.finalize()).decode()
        except ValueError:
            return None

    def _password_accepted(self, wrapped: str | None) -> bool:
        if self.account_password is None:
            return True
        if self.enc_text != "sha2":
            return wrapped == self.account_password
        trimmed = self.account_password.strip("".join(chr(c) for c in range(0x21)))
        return wrapped == hashlib.sha256(trimmed.encode()).hexdigest()

    def _validate_email(self, url: str, **kwargs: Any) -> CallbackResult:
        self.calls.append(("validate_email", self._decrypt_body(kwargs)))
        self.headers.setdefault("validate_email", []).append(dict(kwargs["headers"]))
        if failure := self._failure_once("validate_email", kwargs):
            return failure
        data = {} if self.enc_text is None else {"enc_text": self.enc_text}
        return self._reply(self._shared_for(kwargs), 0, data)

    def _login(self, url: str, *, region: str = "", **kwargs: Any) -> CallbackResult:
        self._login_calls += 1
        shared = self._shared_for(kwargs)
        payload = self._decrypt_body(kwargs)
        self.calls.append(("login", payload))
        self.headers.setdefault("login", []).append(dict(kwargs["headers"]))
        if failure := self._failure_once("login", kwargs):
            return failure
        wrapped = self._unwrap_password(payload)
        if wrapped is not None:
            self.login_passwords.append(wrapped)
        if not self._password_accepted(wrapped):
            refused = int(const.CloudCode.EMAIL_OR_PASSWORD_ERROR)
            return CallbackResult(
                status=200, body=json.dumps({"code": refused, "msg": "Failed to login."})
            )
        if self.answer_error is not None and payload.get("verify_code"):
            status, error_body = self.answer_error
            return CallbackResult(status=status, body=json.dumps(error_body))
        if code := self.region_login_code.get(region, self.login_code):
            return CallbackResult(
                status=200,
                body=json.dumps({"code": code, "msg": "challenge", **self.login_extra}),
            )
        if region in self.two_step and not payload.get("verify_code"):
            pending = {
                **self.login_data,
                "auth_token": FAKE_PENDING_TOKEN,
                "fa_info": {"info": "use verify code for 2fa", "step": 26052},
            }
            return self._reply(shared, 0, pending)
        ab = str(payload.get("ab"))
        self.last_login_ab[region] = ab
        data = {**self.login_data, "fa_info": {"info": "", "step": 0}}
        if self.one_session_per_install:
            data["auth_token"] = f"{FAKE_AUTH_TOKEN}-{ab}-{self._login_calls}"
            self._install_token[(region, str(kwargs["headers"]["openudid"]))] = data["auth_token"]
        elif ab in self.country_devices:
            data["auth_token"] = f"{FAKE_AUTH_TOKEN}-{ab}"
        self._token_ab[data["auth_token"]] = ab
        return self._reply(shared, 0, data)

    def _client_country(self, url: str, **kwargs: Any) -> CallbackResult:
        self.calls.append(("client_country", self._decrypt_body(kwargs)))
        if failure := self._failure_once("client_country", kwargs):
            return failure
        return self._reply(self._shared_for(kwargs), 0, {"ab_code": self.client_country})

    def _profile(self, url: str, **kwargs: Any) -> CallbackResult:
        self.calls.append(("profile", self._decrypt_body(kwargs)))
        self.headers.setdefault("profile", []).append(dict(kwargs["headers"]))
        if failure := self._failure_once("profile", kwargs):
            return failure
        return self._reply(self._shared_for(kwargs), 0, self.profile)

    def _last_login_code(self, url: str, *, region: str = "", **kwargs: Any) -> CallbackResult:
        self.calls.append(("last_login_code", self._decrypt_body(kwargs)))
        if failure := self._failure_once("last_login_code", kwargs):
            return failure
        code = self.last_login_ab.get(region, "").upper()
        return self._reply(self._shared_for(kwargs), 0, {"ab_code": code})

    def _estimate_domain(self, url: str, **kwargs: Any) -> CallbackResult:
        """Plaintext both ways, as live: no identity, ``data`` not encrypted."""
        payload = json.loads(kwargs["data"])
        self.calls.append(("estimate_domain", payload))
        if failure := self._failure_once("estimate_domain", kwargs):
            return failure
        region = self.country_regions.get(str(payload.get("ab")))
        domain = self.country_domains.get(
            str(payload.get("ab")),
            f"mega-{region}-pr.eufy.com" if region else "aiot-api-eu.eufylife.com",
        )
        body = {"code": 0, "msg": "success!", "data": {"domain": domain, "is_same_region": True}}
        return CallbackResult(status=200, body=json.dumps(body))

    def _send_verify_code(self, url: str, **kwargs: Any) -> CallbackResult:
        payload = self._decrypt_body(kwargs)
        self.code_requests.append((str(kwargs["headers"].get("x-auth-token")), payload))
        if failure := self._failure_once("sendmsg", kwargs):
            return failure
        return self._reply(self._shared_for(kwargs), 0, None)

    def _captcha(self, url: str, **kwargs: Any) -> CallbackResult:
        self.captcha_bodies.append(self._decrypt_body(kwargs))
        self.headers.setdefault("captcha", []).append(dict(kwargs["headers"]))
        if failure := self._failure_once("captcha", kwargs):
            return failure
        return self._reply(self._shared_for(kwargs), 0, self.captcha)

    def _device_list(self, url: str, *, region: str = "", **kwargs: Any) -> CallbackResult:
        payload = self._decrypt_body(kwargs)
        self.calls.append(("devices", payload))
        if failure := self._failure_once("devices", kwargs):
            return failure
        if payload.get("house_id"):
            listed = self.house_devices.get(str(payload["house_id"]), [])
            if region and region != self.region:
                listed = []
            return self._reply(self._shared_for(kwargs), 0, {"devices": listed})
        token = str(kwargs["headers"].get("x-auth-token"))
        if (
            self.one_session_per_install
            and self._install_token.get((region, str(kwargs["headers"]["openudid"]))) != token
        ):
            return CallbackResult(status=401, body=json.dumps({"code": 401, "msg": "expired"}))
        if (ab := self._token_ab.get(token)) in self.country_devices:
            return self._reply(self._shared_for(kwargs), 0, {"devices": self.country_devices[ab]})
        if region and region != self.region:
            return self._reply(
                self._shared_for(kwargs), 0, {"devices": self.region_devices.get(region)}
            )
        data = self.data_override.get("devices", {"devices": self.devices})
        return self._reply(self._shared_for(kwargs), 0, data)

    def _house_list(self, url: str, *, region: str = "", **kwargs: Any) -> CallbackResult:
        self.calls.append(("houses", self._decrypt_body(kwargs)))
        if failure := self._failure_once("houses", kwargs):
            return failure
        houses = self.houses if not region or region == self.region else []
        return self._reply(self._shared_for(kwargs), 0, {"house_infos": houses})

    def _invite_list(self, url: str, *, endpoint: str, **kwargs: Any) -> CallbackResult:
        self.calls.append((endpoint, self._decrypt_body(kwargs)))
        if failure := self._failure_once(endpoint, kwargs):
            return failure
        key = "house_invite_records" if endpoint == "house_invites" else "invites"
        return self._reply(self._shared_for(kwargs), 0, self.invite_data.get(endpoint, {key: []}))

    def _invite_accept(self, url: str, *, endpoint: str, **kwargs: Any) -> CallbackResult:
        self.calls.append((endpoint, self._decrypt_body(kwargs)))
        if failure := self._failure_once(endpoint, kwargs):
            return failure
        return self._reply(self._shared_for(kwargs), 0, None)

    def _security_list(self, url: str, *, endpoint: str, **kwargs: Any) -> CallbackResult:
        self.headers.setdefault(endpoint, []).append(dict(kwargs["headers"]))
        if refused := self._security_refusal(endpoint, kwargs, category=True):
            return refused
        self.calls.append((endpoint, self._decrypt_body(kwargs, SECURITY_REALM)))
        if failure := self._failure_once(endpoint, kwargs, SECURITY_REALM):
            return failure
        entries = (
            self.security_stations if endpoint == "security_stations" else self.security_devices
        )
        return self._reply(self._shared_for(kwargs, SECURITY_REALM), 0, entries)

    def _arming(self, url: str, *, endpoint: str, **kwargs: Any) -> CallbackResult:
        self.headers.setdefault(endpoint, []).append(dict(kwargs["headers"]))
        if refused := self._security_refusal(endpoint, kwargs, category=True):
            return refused
        self.calls.append((endpoint, self._decrypt_body(kwargs, SECURITY_REALM)))
        if failure := self._failure_once(endpoint, kwargs, SECURITY_REALM):
            return failure
        return self._reply(
            self._shared_for(kwargs, SECURITY_REALM), 0, self.arming_data.get(endpoint)
        )

    def _get_ciphers(self, url: str, **kwargs: Any) -> CallbackResult:
        self.headers.setdefault("ciphers", []).append(dict(kwargs["headers"]))
        if refused := self._security_refusal("ciphers", kwargs, category=True):
            return refused
        shared = self._shared_for(kwargs, SECURITY_REALM)
        payload = self._decrypt_body(kwargs, SECURITY_REALM)
        self.calls.append(("ciphers", payload))
        if failure := self._failure_once("ciphers", kwargs, SECURITY_REALM):
            return failure
        if self.cipher_objects is None:
            return self._reply(shared, 0, None)  # empty success
        return self._reply(shared, 0, self.cipher_objects)

    def _public_key(self, url: str, **kwargs: Any) -> CallbackResult:
        """A signed GET: no body, the signature over the timestamp and nonce alone."""
        headers = kwargs["headers"]
        target = URL(str(url))
        self.headers.setdefault("public_key", []).append({**headers, "host": str(target.host)})
        if refused := self._security_refusal("public_key", kwargs, category=True):
            return refused
        shared = self._shared_for(kwargs, SECURITY_REALM)
        if kwargs.get("data") is not None:
            return self._refuse("public_key", "a body on a GET")
        signature = crypto.x_signature(
            crypto.signing_key(shared), headers["x-request-ts"], headers["x-request-once"]
        )
        if headers.get("x-signature") != signature:
            return self._refuse("public_key", "signature not over the timestamp and nonce")
        query = dict(target.query)
        self.calls.append(("public_key", query))
        if failure := self._failure_once("public_key", kwargs, SECURITY_REALM):
            return failure
        key = self.lock_public_keys.get((str(query.get("device_sn")), int(query.get("type", 0))))
        return self._reply(shared, 0, None if key is None else {"public_key": key})

    def _get_dsk(self, url: str, **kwargs: Any) -> CallbackResult:
        shared = self._shared_for(kwargs)
        self.calls.append(("dsk", self._decrypt_body(kwargs)))
        self.headers.setdefault("dsk", []).append(dict(kwargs["headers"]))
        if failure := self._failure_once("dsk", kwargs):
            return failure
        if self.dsk_objects is None:
            return self._reply(shared, 0, {"device_dsks": []})
        return self._reply(shared, 0, {"device_dsks": self.dsk_objects})

    def _push_token(self, url: str, **kwargs: Any) -> CallbackResult:
        self.calls.append(("push", self._decrypt_body(kwargs)))
        if failure := self._failure_once("push", kwargs):
            return failure
        return self._reply(self._shared_for(kwargs), 0, None)  # a bare code 0, as live

    def _get_rom_version(self, url: str, **kwargs: Any) -> CallbackResult:
        shared = self._shared_for(kwargs)
        self.calls.append(("ota", self._decrypt_body(kwargs)))
        self.headers.setdefault("ota", []).append(dict(kwargs["headers"]))
        if failure := self._failure_once("ota", kwargs):
            return failure
        if self.rom_version_data is None:  # up to date: code-0 envelope, 20004 in the data
            reason = f"error: code = {const.OTA_NO_UPGRADE_CODE} reason =  message = "
            return self._reply(shared, 0, {"reason": reason})
        return self._reply(shared, 0, self.rom_version_data)

    def _mqtt_register(self, url: str, *, host: str, **kwargs: Any) -> CallbackResult:
        self.calls.append(("mqtt_register", self._decrypt_body(kwargs)))
        self.headers.setdefault("mqtt_register", []).append({**kwargs["headers"], "host": host})
        if failure := self._failure_once("mqtt_register", kwargs):
            return failure
        return self._reply(self._shared_for(kwargs), 0, self.mqtt_answer)

    def _things(self, url: str, **kwargs: Any) -> CallbackResult:
        payload = self._decrypt_body(kwargs)
        self.calls.append(("things", payload))
        if failure := self._failure_once("things", kwargs):
            return failure
        codes = set(payload.get("product_codes", []))
        default = {"things_list": [t for t in self.things if t["profile"]["product_code"] in codes]}
        return self._reply(self._shared_for(kwargs), 0, self.data_override.get("things", default))


@pytest.fixture
def fake_mega(monkeypatch: pytest.MonkeyPatch) -> FakeMega:
    fake = FakeMega()
    server = crypto.public_key_hex(fake.login_server_key)
    monkeypatch.setattr(crypto, "LOGIN_SERVER_PUBLIC_KEY", server)
    return fake


@pytest.fixture
def cache() -> SessionCache:
    return SessionCache(MemoryStore(), SYNTHETIC.email)
