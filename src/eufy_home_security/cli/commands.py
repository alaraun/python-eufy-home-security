"""Subcommands: build the account, call the library, render."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import json
import os
import secrets
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable, Coroutine, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from functools import partial
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, Any, Self

from ..devices import model_settings
from ..devices.settings import Scope, scope_for_kind
from ..devices.types import MODELS, DeviceKind
from ..events import Event
from ..exceptions import (
    AuthenticationError,
    CloudApiError,
    CommandNotAppliedError,
    LoginChallengeError,
    LoginLimitedError,
    LoginRefusedError,
    MissingDependencyError,
    RateLimitedError,
    SessionRejectedError,
    UnsupportedError,
)
from ..models import STATION_CHANNEL, GuardMode
from ..p2p.discovery import discover_stations
from ..storage import JsonFileStore, async_cached_account
from . import render
from .config import (
    ENV_EMAIL,
    ENV_PASSWORD,
    EXIT_ERROR,
    PROG,
    UsageError,
    default_store_path,
)

if TYPE_CHECKING:
    import aiohttp

    from ..client import EufySecurity
    from ..cloud.api import EufyCloudApi
    from ..cloud.models import CloudDevice
    from ..cloud.status import CloudStatus
    from ..devices.model_settings import Setting, Value
    from ..mqtt.account import EufyMqttAccount
    from ..p2p.session.media_stream import LiveStream
    from ..station import Station

LOGIN_CHALLENGE_ROUNDS = 3
_LOGINS_WITH_CODE = 2
"""Logins of the budget a sign-in with an e-mailed code takes: the one that asks for it and
its answer."""
NEW_CAPTCHA_PICTURE = "?"
"""The captcha prompt's answer that fetches a new picture instead (no login)."""
_MQTT_CONNECT_WAIT = 30.0
"""Seconds ``mqtt --connect`` waits for the broker connection."""
MAX_DEVICE_CHANNEL = 50
"""Highest sub-device channel a station addresses; the station itself is ``STATION_CHANNEL``."""

type Prompt = Callable[[str], str]


@dataclass(slots=True)
class Context:
    """What a command runs with: parsed arguments, environment, prompts, HTTP session.

    The HTTP session (and aiohttp itself, the CLI's slowest import) is created on
    first use, so commands that never touch the cloud do not pay for it.
    """

    args: argparse.Namespace
    env: Mapping[str, str]
    prompt: Prompt = input
    secret_prompt: Prompt = field(default=getpass.getpass)
    http: aiohttp.ClientSession | None = None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self.http is not None:
            await self.http.close()
            self.http = None

    def http_session(self) -> aiohttp.ClientSession:
        """The shared HTTP session, opened on first call."""
        if self.http is None:
            import aiohttp  # noqa: PLC0415 - see the class docstring

            self.http = aiohttp.ClientSession()
        return self.http

    @property
    def show_serials(self) -> bool:
        return not self.args.redact_serials

    @property
    def store_path(self) -> Path:
        store: Path | None = self.args.store
        return store.expanduser() if store is not None else default_store_path(self.env)

    async def ask(self, question: str, *, secret: bool = False) -> str:
        """Prompt for an answer; a secret is returned verbatim (spaces can be part of it)."""
        answer = await asyncio.to_thread(self.secret_prompt if secret else self.prompt, question)
        if not answer.strip():
            raise UsageError("no answer given")
        return answer if secret else answer.strip()


# ── account and station ──────────────────────────────────────────────────────


async def open_account(ctx: Context, *, station_sn: str | None = None) -> EufySecurity:
    """An :class:`EufySecurity` for the configured account (not yet logged in).

    The e-mail comes from ``--email``, ``$EUFY_EMAIL`` or the session cache; the
    password from ``$EUFY_PASSWORD`` or a prompt that is only shown if a login
    actually happens (a cached session needs none); a typed one is sent even when eufy
    refused it before, that of the environment only by ``login``. ``--host`` applies to
    ``station_sn`` only (see :func:`_pinned_station_serial`). An option the library
    refuses (a malformed e-mail, country code or local port) raises
    :class:`UsageError`.
    """
    from ..client import EufySecurity  # noqa: PLC0415 - aiohttp and the cloud, see Context

    store = JsonFileStore(ctx.store_path)
    email = ctx.args.email or ctx.env.get(ENV_EMAIL) or await async_cached_account(store)
    if not email:
        raise UsageError(
            f"no account e-mail: pass --email or set ${ENV_EMAIL} (remembered after a login)"
        )

    async def prompt_password() -> str:
        eufy.cloud.by_user = True
        return await ctx.ask(f"eufy password for {email}: ", secret=True)

    hosts = {station_sn: ctx.args.host} if station_sn and ctx.args.host else None
    ports = {station_sn: ctx.args.local_port} if station_sn and ctx.args.local_port else None
    try:
        eufy = EufySecurity(
            ctx.http_session,
            email,
            ctx.env.get(ENV_PASSWORD) or prompt_password,
            store=store,
            country=[c.strip() for c in ctx.args.country.split(",") if c.strip()],
            region=ctx.args.region,
            station_hosts=hosts,
            local_ports=ports,
            rtc=ctx.args.rtc,
        )
    except ValueError as err:
        raise UsageError(str(err)) from err
    return eufy


def select_station(stations: Sequence[Station], wanted: str | None, *, show: bool) -> Station:
    """The station named by ``--station`` (serial or name), or the only one."""
    if not stations:
        raise UsageError("the account has no station")
    if wanted:
        key = wanted.strip().lower()
        for station in stations:
            if key in {station.serial.lower(), station.name.lower()}:
                return station
    elif len(stations) == 1:
        return stations[0]
    choices = ", ".join(f'"{s.name}" {render.fmt_serial(s.serial, show)}' for s in stations)
    problem = f"no station matches {wanted!r}" if wanted else "several stations on this account"
    raise UsageError(f"{problem}; pass --station SERIAL or NAME. Choices: {choices}")


async def _login_and_pick(ctx: Context, eufy: EufySecurity) -> Station:
    await eufy.async_login()
    return await _select_refreshing(ctx, eufy)


async def _select_refreshing(
    ctx: Context, eufy: EufySecurity, wanted: str | None = None
) -> Station:
    """Pick the station from the cached device list, refreshing once on a named miss.

    A wanted serial or name that is not in the cached list is refetched from the
    cloud before giving up, so a station added since the last fetch is found; an
    ambiguous or empty match is not (a refresh would not disambiguate it).
    """
    wanted = wanted if wanted is not None else ctx.args.station
    try:
        return select_station(await eufy.async_discover(), wanted, show=ctx.show_serials)
    except UsageError:
        if not wanted:
            raise
        stations = await eufy.async_discover(refresh=True)
        return select_station(stations, wanted, show=ctx.show_serials)


async def _pinned_station_serial(ctx: Context) -> str | None:
    """With ``--host`` or ``--local-port``, the serial of the station they apply to.

    Both are keyed by serial in the library, so ``--station`` (a serial or a name) or
    the account's only station is resolved on a probe account first.
    """
    if not (ctx.args.host or ctx.args.local_port):
        return None
    async with await open_account(ctx) as probe:
        return (await _login_and_pick(ctx, probe)).serial


async def _with_station[T](ctx: Context, action: Callable[[Station], Awaitable[T]]) -> T:
    """Log in, pick the station, run ``action`` against it, close everything."""
    serial = await _pinned_station_serial(ctx)
    async with await open_account(ctx, station_sn=serial) as eufy:
        await eufy.async_login()
        station = await _select_refreshing(ctx, eufy, serial or ctx.args.station)
        return await action(station)


# ── commands ─────────────────────────────────────────────────────────────────


async def cmd_discover(ctx: Context) -> int:
    found = await discover_stations(
        timeout=ctx.args.timeout,
        port=ctx.args.port,
        target=ctx.args.broadcast,
        local_port=ctx.args.local_port,
    )
    print(render.render_discovered(found))
    return 0


async def cmd_settings(ctx: Context) -> int:
    """The per-mode settings; with ``--model PN`` PN's settings from its bundled file.

    Offline: no login, no HTTP session, no station.
    """
    if ctx.args.model is None:
        print(
            render.render_mode_table_settings(
                {
                    "cameras": model_settings.mode_table_settings(Scope.CAMERA),
                    "doorbells": model_settings.mode_table_settings(Scope.DOORBELL),
                    "sensors": model_settings.mode_table_settings(Scope.SENSOR),
                }
            )
        )
        return 0
    typed: str = ctx.args.model.strip()
    code = model_settings.canonical_code(typed)
    if code is None:
        print(render.render_model_settings(typed, ()))
        return 0
    # The first lookup of a code reads its bundled file (package data): off the loop.
    settings = await asyncio.to_thread(model_settings.settings_of, code)
    model = MODELS.get(code)
    kind = model.kind if model is not None else None
    mode_table = (
        model_settings.mode_table_settings(scope_for_kind(kind))
        if settings and kind is not DeviceKind.STATION
        else ()
    )
    print(render.render_model_settings(code, [settings[k] for k in sorted(settings)], mode_table))
    return 0


async def cmd_login(ctx: Context) -> int:
    async with await open_account(ctx) as eufy:
        if not eufy.cache.loaded:
            await eufy.cache.async_load()
        eufy.cloud.by_user = True  # a password eufy refused before is sent again
        # Running `login` is the user's decision to take the account back from another client,
        # else to replace each session eufy still refuses. The question never logs in.
        replaced = eufy.session_replaced
        refused = [] if replaced else await eufy.cloud.async_refused_sessions()
        left = {str(err.scope) for err in refused if not await _renew_session(ctx, eufy, err)}
        await _log_in(ctx, eufy, force=replaced)
        waiting = await _log_in_to_waiting(ctx, eufy)
        discovered = False
        if not left:
            # Its device list accepts the new sessions; the question then has none to ask.
            with contextlib.suppress(SessionRejectedError):
                await eufy.async_discover()
                discovered = True
        for err in await eufy.cloud.async_refused_sessions():
            if err.scope not in left:
                left.add(str(err.scope))
                _tell_left(err.scope, f"eufy refuses its session ({err})", _LATER)
        if left:
            return EXIT_ERROR
        if not discovered:
            # No session is left to blame: get the list now, or raise why there is none.
            await eufy.async_discover()
        # Setup time is when the user can still fix the network: say what it needs.
        paths = await eufy.async_probe_lan()
    print(f"Logged in; session cached in {ctx.store_path}")
    if paths:
        print()
        print(render.render_network(paths, show_serials=ctx.show_serials))
    return EXIT_ERROR if waiting else 0


async def _log_in_to_waiting(ctx: Context, eufy: EufySecurity) -> bool:
    """Log in to each changed country eufy wants an answer or another password for, asking the
    user. Whether a country is still not in use; each is told with the reason."""
    from ..cloud.status import CountryRefusal  # noqa: PLC0415 - the cloud, see Context

    questions = {
        CountryRefusal.VERIFY_CODE: "an e-mailed code",
        CountryRefusal.CAPTCHA: "a captcha",
    }
    late: dict[str, str] = {}
    for country, status in (await eufy.async_cloud_status()).countries_waiting.items():
        # Without a password a changed country is not tried by itself. Without a scope (its
        # cluster is not known) the login would go to the country in use.
        missing = (
            status.refusal is None
            and status.scope is not None
            and not (eufy.cache.password or ctx.env.get(ENV_PASSWORD))
        )
        if missing or status.refusal is CountryRefusal.PASSWORD:
            why = "no password is stored" if missing else "eufy refused the password"
            asks = f"{why} for country {country}; password (Enter to skip): "
            with contextlib.suppress(
                AuthenticationError, CloudApiError, RateLimitedError, UsageError, EOFError
            ):
                password = await ctx.ask(asks, secret=True)
                await _log_in(ctx, eufy, force=True, scope=status.scope, password=password)
            continue
        question = questions.get(status.refusal) if status.refusal else None
        if question is None:
            continue
        few = _too_few_logins(await eufy.async_cloud_status(), str(status.scope), question)
        if few is not None:
            late[country] = f" ({few[0]}; {few[1]})"
            continue
        with contextlib.suppress(CloudApiError, RateLimitedError, SessionRejectedError):
            await _log_in(ctx, eufy, force=True, scope=status.scope)
    waiting = (await eufy.async_cloud_status()).countries_waiting
    for country, status in waiting.items():
        reason = {
            None: "eufy could not be asked yet",
            CountryRefusal.LOGIN: "eufy refuses the login",
            CountryRefusal.PASSWORD: "eufy refuses the e-mail or password for it",
            CountryRefusal.SESSION: "eufy refuses the session of its login",
            CountryRefusal.VERIFY_CODE: "eufy wants an e-mailed code",
            CountryRefusal.CAPTCHA: "eufy wants a captcha answered",
            CountryRefusal.NO_CLUSTER: "eufy does not know the country",
        }[status.refusal]
        print(
            f"{PROG}: country {country} is not in use: {reason}{late.get(country, '')}; "
            "the countries before it stay in use",
            file=sys.stderr,
        )
    return bool(waiting)


_LATER = f"run `{PROG} login` again later"


def _tell_left(scope: str | None, why: str, then: str) -> None:
    print(f"{PROG}: {scope}: {why}; {then}", file=sys.stderr)


def _too_few_logins(
    status: CloudStatus, scope: str, question: str = "an e-mailed code"
) -> tuple[str, str] | None:
    """Why no sign-in to ``scope`` that asks ``question`` is started, and what to run when: the
    login budget would refuse its answer. None when enough logins are left."""
    cluster = scope.partition(":")[0]
    region = next((r for s, r in status.regions.items() if s.partition(":")[0] == cluster), status)
    free = status.login_budget - region.logins_in_window
    if free >= _LOGINS_WITH_CODE:
        return None
    # All of the budget is back after the window; a login hold-off can be longer.
    full_in = max(status.login_window, region.next_login_allowed_in)
    return (
        f"a sign-in with {question} takes {_LOGINS_WITH_CODE} logins, and {max(free, 0)} "
        f"of the {status.login_budget} allowed in {render.duration(status.login_window)} are left",
        f"run `{PROG} login` again in {render.duration(full_in)}",
    )


async def _renew_session(ctx: Context, eufy: EufySecurity, refused: SessionRejectedError) -> bool:
    """Replace the session of one login scope; False, with the reason and the next step told,
    when it could not be. A wrong password or code, and an unreachable cloud, raise."""
    scope, cloud = str(refused.scope), eufy.cloud
    status = cloud.cloud_status()
    if scope not in status.regions:
        return True  # the country lookup of an earlier login ended this scope
    if refused.next_login_in is None and (late := _too_few_logins(status, scope)) is not None:
        _tell_left(scope, f"not signed in to: {late[0]}", late[1])
        return False
    print(f"eufy refuses the {scope} session; signing in to {scope} again")
    try:
        await _log_in(ctx, eufy, force=True, scope=scope)
    except LoginLimitedError as err:
        wait = render.duration(err.retry_after)
        _tell_left(scope, f"not signed in to: {err}", f"run `{PROG} login` again in {wait}")
    except (LoginRefusedError, CloudApiError) as err:
        aside = scope in cloud.refused_regions()
        _tell_left(
            scope,
            f"eufy refused the login ({err})",
            f"run `{PROG} devices --rescan-regions`, then `{PROG} login`" if aside else _LATER,
        )
    else:
        print(f"Signed in to {scope}")
        return True
    return False


async def _log_in(
    ctx: Context,
    eufy: EufySecurity,
    *,
    force: bool,
    scope: str | None = None,
    password: str | None = None,
) -> None:
    """``async_login``, or ``async_reauthenticate`` with ``password``, asking the user for the
    answer to each challenge."""
    log_in = (
        partial(eufy.async_reauthenticate, password)
        if password
        else partial(eufy.async_login, force=force)
    )
    answer: dict[str, str] = {}
    for attempt in range(1, LOGIN_CHALLENGE_ROUNDS + 1):
        try:
            await log_in(**answer, scope=scope)
            return
        except LoginChallengeError as challenge:
            if attempt == LOGIN_CHALLENGE_ROUNDS:
                # no attempt left to use an answer: do not ask for one
                raise UsageError(
                    f"gave up after {LOGIN_CHALLENGE_ROUNDS} login challenges"
                ) from None
            answer = await _answer_challenge(ctx, eufy, challenge, scope)


async def _answer_challenge(
    ctx: Context, eufy: EufySecurity, challenge: LoginChallengeError, scope: str | None
) -> dict[str, str]:
    if challenge.kind == "verify_code":
        code = await ctx.ask("eufy e-mailed a verification code; enter it: ")
        return {"verify_code": code, "login_id": challenge.login_id}
    if challenge.kind == "captcha":
        captcha_id, image = challenge.captcha_id, challenge.captcha_image
        while True:
            path = await asyncio.to_thread(_write_captcha, image)
            print(f"Captcha image written to {path}")
            answer = await ctx.ask(
                f"Characters shown in the captcha ({NEW_CAPTCHA_PICTURE} for a new picture): "
            )
            if answer != NEW_CAPTCHA_PICTURE:
                break
            new = await eufy.async_new_captcha(login_id=challenge.login_id or None, scope=scope)
            captcha_id, image = new.captcha_id, new.captcha_image
        return {"captcha_id": captcha_id, "captcha_answer": answer, "login_id": challenge.login_id}
    raise challenge


def _write_captcha(data_uri: str) -> Path:
    data, suffix = render.decode_data_uri(data_uri)
    with tempfile.NamedTemporaryFile(prefix="eufy-captcha-", suffix=suffix, delete=False) as fh:
        fh.write(data)
    return Path(fh.name)


async def cmd_network(ctx: Context) -> int:
    serial = await _pinned_station_serial(ctx)
    async with await open_account(ctx, station_sn=serial) as eufy:
        await eufy.async_login()
        await eufy.async_discover()
        paths = await eufy.async_probe_lan()
    print(render.render_network(paths, show_serials=ctx.show_serials))
    return 0


async def cmd_devices(ctx: Context) -> int:
    async with await open_account(ctx) as eufy:
        await eufy.async_login()
        devices = await eufy.cloud.async_get_devices(
            refresh=True, rescan_regions=ctx.args.rescan_regions
        )
        fetched = eufy.cloud.device_list_source == "fetched"
        refused = eufy.cloud.refused_regions()
    # Both read package data.
    batteries = await asyncio.to_thread(_lock_batteries, devices)
    # A refused region's records are from an earlier list, as all are in one not fetched.
    listed = [d for d in devices if fetched and d.region not in refused]
    online = await asyncio.to_thread(_locks_online, listed)
    print(
        render.render_devices(
            devices, show_serials=ctx.show_serials, batteries=batteries, online=online
        )
    )
    return 0


def _lock_batteries(devices: Sequence[CloudDevice]) -> dict[str, int]:
    """The battery level the device list gives for each lock, by serial."""
    from ..station.locks import listed_battery  # noqa: PLC0415 - loads the lock ciphers

    levels = {d.device_sn: listed_battery(d) for d in devices}
    return {serial: battery.level for serial, battery in levels.items() if battery is not None}


def _locks_online(devices: Sequence[CloudDevice]) -> dict[str, str]:
    """Whether the device list has each lock online, by serial: ``yes``, ``no`` or
    ``no (REASON)``; none for a lock the list does not tell about."""
    from ..devices.online import listed_online  # noqa: PLC0415 - loads the model settings
    from ..station.locks import is_graded_lock  # noqa: PLC0415 - loads the lock ciphers

    listed = {d.device_sn: d for d in devices}
    found = {}
    for device in filter(is_graded_lock, devices):
        if (status := listed_online(device, listed)) is not None:
            reason = "" if status.code is None else f" ({status.code})"
            found[device.device_sn] = "yes" if status.online else f"no{reason}"
    return found


async def cmd_lock_settings(ctx: Context) -> int:
    """What a fresh device list names for one lock; asks the lock nothing."""
    serial = ctx.args.serial.strip().upper()
    async with await open_account(ctx) as eufy:
        await eufy.async_login()
        await eufy.async_discover(refresh=True)
        settings = eufy.lock_settings(serial)
        fetched = eufy.device_list_source == "fetched"
    if settings is None:
        raise UsageError(
            "the device list names no lock settings for that device (or this account is the "
            "lock's guest, whom the eufy app shows none)"
        )
    print(render.render_lock_settings(settings))
    if not fetched:
        print("From the cached device list: the cloud did not answer.")
    return 0


def mqtt_account(cloud: EufyCloudApi) -> EufyMqttAccount:
    """The account's MQTT connections (a seam for tests against a local broker)."""
    from ..mqtt.account import EufyMqttAccount  # noqa: PLC0415 - the optional extra

    return EufyMqttAccount(cloud)


async def cmd_mqtt(ctx: Context) -> int:
    """List the account's MQTT devices; with ``--connect``, fetch the certificate, connect,
    subscribe their answer topics and listen, never publishing anything."""
    from ..mqtt import mqtt_devices, topic_code  # noqa: PLC0415
    from ..mqtt.envelope import response_topic  # noqa: PLC0415

    async with await open_account(ctx) as eufy:
        await eufy.async_login()
        every = await asyncio.to_thread(mqtt_devices, await eufy.cloud.async_get_devices())
        devices, subscribe = every, None
        if ctx.args.devices:
            wanted = {serial.strip().upper() for serial in ctx.args.devices}
            unknown = wanted - {d.device_sn.upper() for d in every}
            if unknown:
                raise UsageError(
                    f"no MQTT device {', '.join(sorted(unknown))}; `{PROG} mqtt` lists them"
                )
            # The filter narrows the subscriptions; the certificate covers every device.
            devices = [d for d in every if d.device_sn.upper() in wanted]
            subscribe = [d.device_sn for d in devices]
        topics = {d.device_sn: response_topic(topic_code(d), d.device_sn) for d in devices}
        print(render.render_mqtt_devices(devices, topics, show_serials=ctx.show_serials))
        if not ctx.args.connect:
            print(
                "Dry run: nothing was requested. --connect fetches the certificate, connects "
                "and subscribes these topics; it never publishes."
            )
            return 0
        if not devices and not ctx.args.connect_empty:
            raise UsageError(
                "the account has no MQTT device; --connect-empty connects without a subscription"
            )
        # One connection per login scope holding MQTT devices.
        account = mqtt_account(eufy.cloud)
        received: list[object] = []
        account.add_listener(received.append)
        try:
            await account.async_start(
                every, subscribe=subscribe, connect_without_devices=ctx.args.connect_empty
            )
            await account.async_wait_connected(_MQTT_CONNECT_WAIT)
            await asyncio.sleep(ctx.args.seconds)
            accepted = len(account.topics & set(topics.values()))
        finally:
            await account.async_stop()
    print("Broker: connected (TLS with the account's client certificate)")
    print(f"Topics accepted: {accepted} of {len(topics)}")
    print(f"Messages received in {ctx.args.seconds:g} s: {len(received)}")
    return 0 if accepted == len(topics) else EXIT_ERROR


async def cmd_invites(ctx: Context) -> int:
    """List the pending invitations, or accept the one ``ID`` names (with ``--code`` or
    a prompt for the code its inviter shared, when it needs one)."""
    async with await open_account(ctx) as eufy:
        await eufy.async_login()
        invites = await eufy.async_pending_invites()
        if ctx.args.action == "list":
            print(render.render_invites(invites, show_serials=ctx.show_serials))
            return 0
        wanted = ctx.args.invite.upper()
        base, _, region = wanted.partition("@")
        refs = render.invite_refs(invites)
        matches = [
            (invite, ref)
            for invite, ref in zip(invites, refs, strict=True)
            if ref.upper().partition("@")[0] == base
            and (not region or invite.region.upper() == region)
        ]
        if len(matches) != 1:
            choices = list(dict.fromkeys(r for r in refs if r.upper().partition("@")[0] == base))
            if len(choices) == 1 and len(matches) > 1:
                raise UsageError(
                    f"invitation {choices[0]} is listed more than once; accept it in the eufy app"
                )
            hint = f" (choices: {', '.join(choices)})" if choices else ""
            raise UsageError(
                f"no single pending invitation {ctx.args.invite}{hint}; `{PROG} invites` lists them"
            )
        ((invite, ref),) = matches
        code = None
        if invite.needs_code:
            code = ctx.args.code or await ctx.ask("Code the inviter shared: ")
        elif ctx.args.code:
            print(f"{PROG}: invitation {ref} needs no code; --code ignored", file=sys.stderr)
        await eufy.async_accept_invite(invite, code=code)
    print(f"Accepted invitation {ref}; `{PROG} devices` lists the shared devices.")
    return 0


async def cmd_status(ctx: Context) -> int:
    serial = await _pinned_station_serial(ctx)
    async with await open_account(ctx, station_sn=serial) as eufy:
        await eufy.async_login()
        station = await _select_refreshing(ctx, eufy, serial or ctx.args.station)
        state = await station.async_update(wake=True)  # an explicit read wakes it
        name = station.name
        if ctx.args.received:
            dump = await station.session.async_get_params(expect_channels=station.channels)
            print(json.dumps(dump.received, indent=2))
        elif ctx.args.json:
            print(json.dumps(render.status_json(state, name=name), indent=2))
        elif ctx.args.raw:
            print(render.render_raw_params(state))
        else:
            codes = {d.product_code for d in (station.device, *station.sub_devices)}
            models = {m.product_code: m for m in eufy.model_status() if m.product_code in codes}
            host = station.session.host
            print(
                render.render_status(
                    state,
                    name=name,
                    host=host,
                    show_serials=ctx.show_serials,
                    models=models,
                    product_code=station.device.product_code,
                )
            )
        return 0


async def cmd_coverage(ctx: Context) -> int:
    async def action(station: Station) -> int:
        state = await station.async_update(wake=True)  # an explicit read wakes it
        print(render.render_coverage(state, show_serials=ctx.show_serials))
        return 0

    return await _with_station(ctx, action)


async def cmd_storage(ctx: Context) -> int:
    async def action(station: Station) -> int:
        storage = await station.async_get_storage()
        if ctx.args.json:
            print(json.dumps(render.storage_json(storage, show_serials=ctx.show_serials), indent=2))
        else:
            print(render.render_storage(storage, name=station.name))
        return 0

    return await _with_station(ctx, action)


async def cmd_guard(ctx: Context) -> int:
    mode: GuardMode | None = None
    if ctx.args.action == "set":
        try:
            mode = GuardMode.parse(ctx.args.mode)
        except ValueError as err:
            raise UsageError(str(err)) from None

    async def action(station: Station) -> int:
        if mode is None:
            state = await station.async_update(wake=True)  # an explicit read wakes it
            print(f"Guard mode: {render.guard_mode_label(state.guard_mode)}")
            return 0
        applied = await station.async_set_guard_mode(mode)
        if applied != mode:
            print(
                f"eufy-security: asked for {render.guard_mode_label(mode)}, the station "
                f"reports {render.guard_mode_label(applied)}",
                file=sys.stderr,
            )
            return EXIT_ERROR
        print(f"Guard mode set: {render.guard_mode_label(applied)}")
        return 0

    return await _with_station(ctx, action)


async def cmd_get(ctx: Context) -> int:
    """Read a setting of the station (no target, or ``--channel 255``) or of a device
    from one fresh parameter dump: ``KEY = VALUE (LABEL) UNIT``, ``unknown`` when the
    dump does not report it."""
    key: str = ctx.args.key
    _check_channel(ctx.args.channel)

    async def action(station: Station) -> int:
        try:
            setting = station.setting(key, device_sn=ctx.args.device, channel=ctx.args.channel)
        except (UnsupportedError, ValueError) as err:
            raise UsageError(f"{err}; `{PROG} settings --model PN` lists a model's keys") from None
        state = await station.async_update(wake=True)  # an explicit read wakes it
        value = state.setting(key, device_sn=ctx.args.device, channel=ctx.args.channel)
        print(f"{key} = {render.render_setting_value(setting, value)}")
        return 0

    return await _with_station(ctx, action)


async def cmd_set(ctx: Context) -> int:
    """Write a setting of the station (no target, or ``--channel 255``) or of a device.

    The key is resolved on the addressed device's model after discovery and the value
    validated against it before anything is sent; the outcome is the station's answer.
    """
    key: str = ctx.args.key
    raw: str = ctx.args.value
    _check_channel(ctx.args.channel)

    async def action(station: Station) -> int:
        try:
            setting = station.setting(key, device_sn=ctx.args.device, channel=ctx.args.channel)
            if not setting.writable:
                raise UnsupportedError(f"{key} is not writable: {setting.note or 'read-only'}")
            value = _validated(setting, raw)
        except (UnsupportedError, ValueError) as err:
            raise UsageError(str(err)) from None
        outcome = await station.async_set_setting(
            key, value, device_sn=ctx.args.device, channel=ctx.args.channel
        )
        target = (
            render.fmt_serial(ctx.args.device, ctx.show_serials)
            if ctx.args.device
            else f"channel {ctx.args.channel}"
            if ctx.args.channel is not None
            else "the station"
        )
        shown = setting.label(value) or render.setting_value(value)
        print(f"{key} = {shown} on {target}: {outcome.value}")
        return 0

    return await _with_station(ctx, action)


def _validated(setting: Setting, raw: str) -> Value:
    """``raw`` as ``setting``'s value: read as a number first when it looks like one
    (a string setting then takes the text as is); the number's error when neither fits."""
    if not _looks_numeric(raw):
        return setting.validate(raw)
    try:
        return setting.validate(int(raw, 0))
    except ValueError:
        with contextlib.suppress(ValueError):
            return setting.validate(raw)
        raise


def _check_channel(channel: int | None) -> None:
    """Refuse, before any login, a channel no station addresses."""
    if channel is not None and not (
        0 <= channel <= MAX_DEVICE_CHANNEL or channel == STATION_CHANNEL
    ):
        raise UsageError(
            f"--channel must be 0-{MAX_DEVICE_CHANNEL} or {STATION_CHANNEL} (the station), "
            f"got {channel}"
        )


def _looks_numeric(text: str) -> bool:
    try:
        int(text, 0)
    except ValueError:
        return False
    return True


def date_window(days: int, today: date) -> tuple[str, str]:
    """``(start, end)`` as ``YYYYMMDD`` covering the last ``days`` days up to ``today``."""
    return (today - timedelta(days=days)).strftime("%Y%m%d"), today.strftime("%Y%m%d")


async def cmd_events(ctx: Context) -> int:
    start, end = date_window(ctx.args.days, datetime.now().astimezone().date())

    async def action(station: Station) -> int:
        rows = await station.async_query_events(
            start,
            end,
            device_sns=ctx.args.devices,
            count=ctx.args.count,
            table=ctx.args.table,
        )
        if ctx.args.media_only:
            rows = [row for row in rows if render.has_media(row)]
        if ctx.args.json:
            print(json.dumps(rows, indent=2, default=str))
        else:
            print(render.render_events(rows, start, end, show_serials=ctx.show_serials))
        return 0

    return await _with_station(ctx, action)


async def cmd_history(ctx: Context) -> int:
    start, end = date_window(ctx.args.days, datetime.now().astimezone().date())

    async def action(station: Station) -> int:
        records = await station.async_list_history(start, end, count=ctx.args.count)
        rows = [dict(record.raw) for record in records]
        if ctx.args.media_only:
            rows = [row for row in rows if render.has_media(row)]
        if ctx.args.json:
            print(json.dumps(rows, indent=2, default=str))
        else:
            print(render.render_events(rows, start, end, show_serials=ctx.show_serials))
        return 0

    return await _with_station(ctx, action)


_PERSON_TABLES = {
    "people": ("person_basic_info", "recognised people"),
    "faces": ("face_feature_info", "face pictures"),
    "bodies": ("reid_feature_info", "body (re-ID) pictures"),
}


async def cmd_persons(ctx: Context) -> int:
    table, title = _PERSON_TABLES[ctx.args.kind]
    # The person library has no date: ask for a wide range so the query misses nothing.
    start, end = date_window(3650, datetime.now().astimezone().date())

    async def action(station: Station) -> int:
        rows = await station.async_query_events(start, end, table=table, count=ctx.args.count)
        if ctx.args.json:
            print(json.dumps(rows, indent=2, default=str))
        else:
            print(render.render_entities(rows, title))
        return 0

    return await _with_station(ctx, action)


async def cmd_image(ctx: Context) -> int:
    out: Path = ctx.args.out

    async def action(station: Station) -> int:
        blob = await station.async_fetch_image(ctx.args.path)
        await asyncio.to_thread(out.write_bytes, blob)
        print(f"Wrote {len(blob)} bytes to {out} [{render.describe_image(blob)}]")
        return 0

    return await _with_station(ctx, action)


MEDIA_FLUSH_BYTES = 1 << 20


def _media_target(ctx: Context) -> dict[str, Any]:
    if ctx.args.device is not None:
        return {"device_sn": ctx.args.device}
    return {"channel": ctx.args.channel}


def _append(path: Path, data: bytes) -> None:
    with path.open("ab") as fh:
        fh.write(data)


async def _save_stream(stream: LiveStream, prefix: Path, *, seconds: float | None) -> None:
    """Write a stream to ``PREFIX.hevc`` or ``PREFIX.h264`` (by the codec of its first video
    frame) and ``PREFIX.aac``; ``seconds`` counts from the first frame.

    Frames are flushed as they arrive, so memory stays flat and a stream that fails
    part-way still leaves what came before the failure on disk.
    """
    from ..p2p.media import MediaKind, VideoCodec  # noqa: PLC0415 (keeps the CLI light)

    paths = {"video": Path(f"{prefix}.{VideoCodec.HEVC}"), "audio": Path(f"{prefix}.aac")}
    pending = {kind: bytearray() for kind in paths}
    frames = dict.fromkeys(paths, 0)
    size = dict.fromkeys(paths, 0)
    keyframes = 0
    deadline: float | None = None
    for path in paths.values():
        await asyncio.to_thread(path.write_bytes, b"")

    async def flush(kind: str) -> None:
        if pending[kind]:
            await asyncio.to_thread(_append, paths[kind], bytes(pending[kind]))
            pending[kind].clear()

    try:
        async with stream:
            async for frame in stream:
                if deadline is None and seconds is not None:
                    deadline = time.monotonic() + seconds
                if frame.kind is MediaKind.VIDEO and not frames["video"] and frame.codec:
                    await asyncio.to_thread(paths["video"].unlink)
                    paths["video"] = Path(f"{prefix}.{frame.codec}")
                    await asyncio.to_thread(paths["video"].write_bytes, b"")
                pending[frame.kind] += frame.data
                frames[frame.kind] += 1
                size[frame.kind] += len(frame.data)
                keyframes += frame.is_keyframe
                if len(pending[frame.kind]) >= MEDIA_FLUSH_BYTES:
                    await flush(frame.kind)
                if deadline is not None and time.monotonic() >= deadline:
                    break
            else:
                if seconds is not None:
                    print("The stream went quiet before --seconds elapsed", file=sys.stderr)
    finally:
        for kind in paths:
            await flush(kind)
    print(
        f"Wrote {frames['video']} video frames ({keyframes} keyframes, {size['video']} bytes) "
        f"to {paths['video']} and {frames['audio']} audio frames to {paths['audio']}"
    )
    if stream.dropped:
        print(f"Dropped {stream.dropped} frames: the writer fell behind", file=sys.stderr)
    if stream.skipped:
        print(
            f"Skipped {stream.skipped} video frames waiting for a keyframe after a frame that "
            "could not be delivered whole",
            file=sys.stderr,
        )


async def cmd_live(ctx: Context) -> int:
    async def action(station: Station) -> int:
        stream = await station.async_open_live(**_media_target(ctx), preset=ctx.args.preset)
        await _save_stream(stream, ctx.args.out, seconds=ctx.args.seconds)
        return 0

    return await _with_station(ctx, action)


async def cmd_recording(ctx: Context) -> int:
    async def action(station: Station) -> int:
        stream = await station.async_open_recording(
            ctx.args.path, **_media_target(ctx), download=ctx.args.download
        )
        await _save_stream(stream, ctx.args.out, seconds=None)
        return 0

    return await _with_station(ctx, action)


async def cmd_snapshot(ctx: Context) -> int:
    out: Path = ctx.args.out

    async def action(station: Station) -> int:
        blob = await station.async_snapshot(**_media_target(ctx), recording=ctx.args.recording)
        await asyncio.to_thread(out.write_bytes, blob)
        from ..p2p.media import VideoCodec, picture_codec  # noqa: PLC0415 (keeps the CLI light)

        codec = picture_codec(blob) or VideoCodec.HEVC
        print(
            f"Wrote a {len(blob)}-byte {codec.name} keyframe to {out} "
            f"(to a JPEG: ffmpeg -f {codec} -i {out} -frames:v 1 still.jpg)"
        )
        return 0

    return await _with_station(ctx, action)


async def cmd_quick_response(ctx: Context) -> int:
    device: str = ctx.args.device
    serial = await _pinned_station_serial(ctx)
    async with await open_account(ctx, station_sn=serial) as eufy:
        await eufy.async_login()
        await eufy.async_discover()
        if eufy.station_for(device) is None:
            await eufy.async_discover(refresh=True)
        shown = render.fmt_serial(device, ctx.show_serials)
        if ctx.args.action == "play":
            await eufy.async_play_quick_response(device, ctx.args.voice)
            print(f"The station took quick response {ctx.args.voice} for {shown}")
            return 0
        responses = await eufy.async_quick_responses(device)
        if ctx.args.json:
            print(json.dumps(render.quick_responses_json(responses), indent=2))
        else:
            print(render.render_quick_responses(responses, shown))
        return 0


async def cmd_device_alarm(ctx: Context) -> int:
    """``device-alarm list|trigger|stop --device SN``: a device's own alarm choices, or
    start or stop one (:meth:`~..station.Station.async_trigger_device_alarm`). The station
    is :meth:`~..client.EufySecurity.station_for` the device, the device list refetched
    once on a miss."""
    from ..devices.device_alarm import DeviceAlarm  # noqa: PLC0415 (keeps the CLI light)
    from ..p2p.session import CommandOutcome  # noqa: PLC0415 (keeps the CLI light)
    from .app import describe_error  # noqa: PLC0415 (app imports this module)

    device: str = ctx.args.device
    shown = render.fmt_serial(device, ctx.show_serials)
    serial = await _pinned_station_serial(ctx)
    async with await open_account(ctx, station_sn=serial) as eufy:
        await eufy.async_login()
        await eufy.async_discover()
        station = eufy.station_for(device)
        if station is None:
            await eufy.async_discover(refresh=True)
            station = eufy.station_for(device)
        if station is None:
            raise UsageError(
                f"no station of this account serves {shown}; `{PROG} devices` lists the devices"
            )
        station_shown = render.fmt_serial(station.serial, ctx.show_serials)
        default = station.device_alarm_default(device)
        if ctx.args.action == "list":
            choices = station.device_alarms(device)
            listing = (choices, default, shown, station_shown)
            alarm_test = station.device_alarm_test(device)
            if ctx.args.json:
                listed = render.device_alarms_json(*listing, alarm_test=alarm_test)
                print(json.dumps(listed, indent=2))
            else:
                print(render.render_device_alarms(*listing, alarm_test=alarm_test))
            return 0
        alarm = default if ctx.args.choice is None else DeviceAlarm(ctx.args.choice)
        start = ctx.args.action == "trigger"
        send = station.async_trigger_device_alarm if start else station.async_stop_device_alarm
        try:
            outcome = await send(device, alarm)
        except CommandNotAppliedError as err:
            print(
                f"{PROG}: {describe_error(err)}. Neither the station's reply nor a siren frame "
                f"of {shown} followed the acknowledgement; a run with wire dumps logs what the "
                f"station sent: {PROG} -vv --wire device-alarm {ctx.args.action} --device SN",
                file=sys.stderr,
            )
            return EXIT_ERROR
        # A device without a default offers no alarm: the library refused it above.
        name = "?" if alarm is None else alarm.name
        if ctx.args.json:
            result = {
                "device_sn": shown,
                "station_sn": station_shown,
                "action": ctx.args.action,
                "choice": None if alarm is None else alarm.value,
                "name": name,
                "outcome": outcome.value,
            }
            print(json.dumps(result, indent=2))
        else:
            note = ""
            if outcome is CommandOutcome.DELIVERED:
                note = " (the station's receipt, the app's result for an alarm test)"
            print(f"{ctx.args.action} {name} on {shown}: {outcome.value}{note}")
        return 0


async def cmd_monitor(ctx: Context) -> int:
    host_serial = await _pinned_station_serial(ctx)
    async with await open_account(ctx, station_sn=host_serial) as eufy:
        await eufy.async_login()
        stations = await eufy.async_discover()
        wanted = host_serial or (
            select_station(stations, ctx.args.station, show=ctx.show_serials).serial
            if ctx.args.station
            else None
        )

        def on_event(event: Event) -> None:
            sn = getattr(event, "station_sn", None)
            if wanted and sn and sn != wanted:
                return
            if ctx.args.json:
                print(json.dumps(render.event_json(event), default=str), flush=True)
            else:
                line = render.render_event(
                    event, now=datetime.now().astimezone(), show_serials=ctx.show_serials
                )
                print(line, flush=True)

        unsubscribe = eufy.subscribe(on_event)
        try:
            await eufy.async_start(p2p=not ctx.args.no_p2p, push=not ctx.args.no_push)
            print(
                f"Monitoring {len(stations)} station(s) "
                f"({', '.join(render.fmt_serial(s.serial, ctx.show_serials) for s in stations) or 'none'}); "
                "Ctrl+C to stop. An idle home is quiet.",
                file=sys.stderr,
                flush=True,
            )
            await asyncio.Event().wait()
        finally:
            unsubscribe()
    return 0  # pragma: no cover - only Ctrl+C ends the wait


_SECRETS_WARNING = (
    "WARNING: {path} holds the raw identifiers and keys of your station and account "
    "(serial, P2P id and license, contact id, addresses, the device's answer). Never "
    "post it publicly; send it only to a maintainer who asked for it, privately."
)


async def cmd_diagnose(ctx: Context) -> int:
    """``diagnose rtc``: the read-only WebRTC report of the account's routed stations
    (:mod:`~..rtc.diagnostics`). Logs in with the cached session and fetches the device
    list; registers no push token and starts no station session."""
    from ..rtc import diagnostics as diag  # noqa: PLC0415 - the rtc package, on demand
    from ..rtc.ice import require_aioice  # noqa: PLC0415

    seconds = diag.DEFAULT_WATCH if ctx.args.seconds is None else ctx.args.seconds
    if seconds > diag.MAX_WATCH:
        raise UsageError(f"--seconds must be at most {diag.MAX_WATCH:g}")
    try:
        require_aioice()
    except MissingDependencyError as err:  # before any login
        raise UsageError(f"{err}: pip install 'eufy-home-security[rtc]'") from err
    out: Path = ctx.args.out or Path(f"eufy-rtc-diagnose-{int(time.time())}.json")
    async with await open_account(ctx) as eufy:
        await eufy.async_login()
        # Fetched, not cached: the cache keeps no signaling inputs.
        devices = await eufy.cloud.async_fetch_devices()
        targets = diag.rtc_stations(devices, ctx.args.serial)
        if not targets:
            raise UsageError(
                f"no station {render.fmt_serial(ctx.args.serial, False)} on this account"
                if ctx.args.serial
                else "no station on this account is reached over WebRTC; name one: "
                f"{PROG} diagnose rtc SERIAL"
            )
        user_id = eufy.cloud.user_id
        if not user_id:
            raise UsageError("logged in, but the cloud named no user id; run login again")
        app_id = secrets.token_hex(8)
        reports = []
        for station, reason in targets:
            print(
                f"Diagnosing {render.fmt_serial(station.device_sn, False)} ({reason}): "
                f"up to {diag.station_budget(seconds, ctx.args.probe_kinds):.0f} s ...",
                file=sys.stderr,
                flush=True,
            )
            reports.append(
                await diag.async_diagnose_station(
                    station,
                    devices,
                    user_id=user_id,
                    app_id=app_id,
                    seconds=seconds,
                    probe_kinds=ctx.args.probe_kinds,
                    reason=reason,
                )
            )
    stations = [r.as_dict() for r in reports]
    document = {
        "library_version": _library_version(),
        "options": {
            "seconds": seconds,
            "probe_kinds": ctx.args.probe_kinds,
            "serial": render.fmt_serial(ctx.args.serial, False) if ctx.args.serial else None,
        },
        "stations": stations,
    }
    await asyncio.to_thread(_write_json, out, document, private=False)
    print(render.render_rtc_diagnose(stations))
    print(f"\nReport written to {out}; attach it to your GitHub issue.")
    if not ctx.args.secrets:
        return 0
    secret = out.with_name(f"{out.stem}.secrets.json")
    raw = {"stations": [r.secrets_dict() for r in reports]}
    try:
        await asyncio.to_thread(_write_json, secret, raw, private=True)
    except OSError as exc:  # a symbolic link there (refused) or no write access
        print(
            f"{PROG}: error: secrets file {secret} not written: {exc.strerror or exc} "
            "(the report above is complete)",
            file=sys.stderr,
        )
        return EXIT_ERROR
    print(_SECRETS_WARNING.format(path=secret), file=sys.stderr)
    return 0


def _library_version() -> str | None:
    from importlib.metadata import PackageNotFoundError, version  # noqa: PLC0415

    try:
        return version("eufy-home-security")
    except PackageNotFoundError:
        return None


def _write_json(path: Path, value: object, *, private: bool) -> None:
    """Write ``value`` as indented JSON; ``private`` files are readable by the owner only
    and never written through a symbolic link (``OSError``); Windows has neither guard."""
    text = json.dumps(value, indent=2, default=str) + "\n"
    if not private:
        path.write_text(text, encoding="utf-8")
        return
    nofollow = getattr(os, "O_NOFOLLOW", 0)  # Windows has no such flag
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | nofollow, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        os.fchmod(fh.fileno(), 0o600)
        fh.write(text)


COMMANDS: dict[str, Callable[[Context], Coroutine[Any, Any, int]]] = {
    "discover": cmd_discover,
    "login": cmd_login,
    "devices": cmd_devices,
    "invites": cmd_invites,
    "lock-settings": cmd_lock_settings,
    "mqtt": cmd_mqtt,
    "network": cmd_network,
    "status": cmd_status,
    "coverage": cmd_coverage,
    "storage": cmd_storage,
    "guard": cmd_guard,
    "settings": cmd_settings,
    "get": cmd_get,
    "set": cmd_set,
    "events": cmd_events,
    "history": cmd_history,
    "persons": cmd_persons,
    "image": cmd_image,
    "live": cmd_live,
    "recording": cmd_recording,
    "snapshot": cmd_snapshot,
    "quick-response": cmd_quick_response,
    "device-alarm": cmd_device_alarm,
    "monitor": cmd_monitor,
    "diagnose": cmd_diagnose,
}
