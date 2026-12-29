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
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, Any, Self

from ..devices import model_settings
from ..devices.settings import Scope, scope_for_kind
from ..devices.types import MODELS, DeviceKind
from ..events import Event
from ..exceptions import (
    CommandNotAppliedError,
    CommunicationError,
    LoginChallengeError,
    MissingDependencyError,
    NoCachedSessionError,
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
    from ..devices.model_settings import Setting, Value
    from ..mqtt.account import EufyMqttAccount
    from ..p2p.session.media_stream import LiveStream
    from ..rtc.live_views import ViewCamera, ViewLimits
    from ..station import Station

LOGIN_CHALLENGE_ROUNDS = 3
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


async def open_account(
    ctx: Context, *, station_sn: str | None = None, rtc: bool = False
) -> EufySecurity:
    """An :class:`EufySecurity` for the configured account (not yet logged in).

    The e-mail comes from ``--email``, ``$EUFY_EMAIL`` or the session cache; the
    password from ``$EUFY_PASSWORD`` or a prompt that is only shown if a login
    actually happens (a cached session needs none). ``--host`` applies to
    ``station_sn`` only (see :func:`_pinned_station_serial`). An option the library
    refuses (a malformed e-mail, country code or local port) raises
    :class:`UsageError`. ``rtc`` serves WebRTC stations as ``--rtc`` does.
    """
    from ..client import EufySecurity  # noqa: PLC0415 - aiohttp and the cloud, see Context

    store = JsonFileStore(ctx.store_path)
    email = ctx.args.email or ctx.env.get(ENV_EMAIL) or await async_cached_account(store)
    if not email:
        raise UsageError(
            f"no account e-mail: pass --email or set ${ENV_EMAIL} (remembered after a login)"
        )

    async def prompt_password() -> str:
        return await ctx.ask(f"eufy password for {email}: ", secret=True)

    hosts = {station_sn: ctx.args.host} if station_sn and ctx.args.host else None
    ports = {station_sn: ctx.args.local_port} if station_sn and ctx.args.local_port else None
    try:
        return EufySecurity(
            ctx.http_session,
            email,
            ctx.env.get(ENV_PASSWORD) or prompt_password,
            store=store,
            country=[c.strip() for c in ctx.args.country.split(",") if c.strip()],
            region=ctx.args.region,
            station_hosts=hosts,
            local_ports=ports,
            rtc=rtc or ctx.args.rtc,
        )
    except ValueError as err:
        raise UsageError(str(err)) from err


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
        answer: dict[str, str] = {}
        if not eufy.cache.loaded:
            await eufy.cache.async_load()
        force = await _replaces_session(eufy)
        for attempt in range(1, LOGIN_CHALLENGE_ROUNDS + 1):
            try:
                await eufy.async_login(**answer, force=force)
                break
            except LoginChallengeError as challenge:
                if attempt == LOGIN_CHALLENGE_ROUNDS:
                    # no attempt left to use an answer: do not ask for one
                    raise UsageError(
                        f"gave up after {LOGIN_CHALLENGE_ROUNDS} login challenges"
                    ) from None
                answer = await _answer_challenge(ctx, eufy, challenge)
        await eufy.async_discover()
        if eufy.cloud.session_untried:
            # The cached list answered: ask eufy once, so a refused session is told here.
            await eufy.async_probe_cloud_session()
        # Setup time is when the user can still fix the network: say what it needs.
        paths = await eufy.async_probe_lan()
    print(f"Logged in; session cached in {ctx.store_path}")
    if paths:
        print()
        print(render.render_network(paths, show_serials=ctx.show_serials))
    return 0


async def _replaces_session(eufy: EufySecurity) -> bool:
    """Whether running `login` is the user's decision to replace the cached session: another
    client ended it, or eufy has accepted no call on it and still refuses it when asked. The
    question itself never logs in."""
    if eufy.session_replaced:
        return True
    if not eufy.cloud.session_untried:
        return False
    try:
        await eufy.cloud.async_get_nick_name(eufy.cloud.region, login=False)
    except NoCachedSessionError:
        return True  # refused, or its token ran out
    return False


async def _answer_challenge(
    ctx: Context, eufy: EufySecurity, challenge: LoginChallengeError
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
            new = await eufy.async_new_captcha(login_id=challenge.login_id or None)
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
    """``diagnose rtc`` or ``diagnose live-views``."""
    if ctx.args.kind == "live-views":
        return await _diagnose_live_views(ctx)
    return await _diagnose_rtc(ctx)


def _require_rtc_extra() -> None:
    """Raise :class:`UsageError` with the install command without the ``rtc`` extra."""
    from ..rtc.ice import require_aioice  # noqa: PLC0415 - the rtc package, on demand

    try:
        require_aioice()
    except MissingDependencyError as err:
        raise UsageError(f"{err}: pip install 'eufy-home-security[rtc]'") from err


def _user_id(eufy: EufySecurity) -> str:
    if not (user_id := eufy.cloud.user_id):
        raise UsageError("logged in, but the cloud named no user id; run login again")
    return user_id


async def _diagnose_rtc(ctx: Context) -> int:
    """``diagnose rtc``: the read-only WebRTC report of the account's routed stations
    (:mod:`~..rtc.diagnostics`). Logs in with the cached session and fetches the device
    list; registers no push token and starts no station session."""
    from ..rtc import diagnostics as diag  # noqa: PLC0415 - the rtc package, on demand

    seconds = diag.DEFAULT_WATCH if ctx.args.seconds is None else ctx.args.seconds
    if seconds > diag.MAX_WATCH:
        raise UsageError(f"--seconds must be at most {diag.MAX_WATCH:g}")
    _require_rtc_extra()  # before any login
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
        user_id = _user_id(eufy)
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


def confirm_live_views(args: argparse.Namespace, prompt: Prompt | None = None) -> bool:
    """Print what ``diagnose live-views`` does and ask whether to start; True for a yes, which
    sets ``args.yes``. Sends nothing. Runs before the event loop starts, so Ctrl+C ends the
    program at the question too. Raises :class:`UsageError` for an option out of range, without
    the ``rtc`` extra, when the report cannot be written and when nobody can answer."""
    from . import live_views as text  # noqa: PLC0415 - the rtc package, on demand

    limits = _view_limits(args)
    _require_rtc_extra()
    args.out = args.out or _live_views_file()
    _check_writable(args.out)
    print(text.introduction(limits), flush=True)
    if args.yes:
        return True
    try:
        answer = (prompt or input)(text.ASK)
    except EOFError:
        raise UsageError("nobody to ask; --yes starts without the question") from None
    args.yes = answer.strip().lower() in {"y", "yes"}
    if not args.yes:
        print(text.NOT_STARTED)
    return bool(args.yes)


async def _diagnose_live_views(ctx: Context) -> int:
    """``diagnose live-views``: how many live views of different cameras a station carries at
    once (:mod:`~..rtc.live_views`). Starts only after a yes (:func:`confirm_live_views`), logs
    in with the cached session and fetches the device list once. Registers no push token and
    starts no station session."""
    from ..rtc import live_views as views  # noqa: PLC0415 - the rtc package, on demand
    from . import live_views as text  # noqa: PLC0415 - as above

    if not ctx.args.yes:
        raise UsageError("diagnose live-views starts only after a yes (--yes)")
    limits = _view_limits(ctx.args)
    out: Path = ctx.args.out or _live_views_file()
    reports: list[views.LiveViewsReport] = []

    async def save() -> None:
        document = {
            "library_version": _library_version(),
            "kind": "live-views",
            "options": {
                "max_views": limits.max_views,
                "seconds": limits.seconds,
                "app_seconds": limits.app_seconds,
                "serial": (
                    render.fmt_serial(ctx.args.serial.upper(), False) if ctx.args.serial else None
                ),
                "cameras": [render.fmt_serial(sn.upper(), False) for sn in ctx.args.cameras or ()],
            },
            "stations": [report.as_dict() for report in reports],
        }
        await asyncio.to_thread(_write_json, out, document, private=False)
        print(text.closing(str(out), reports))

    try:
        async with await open_account(ctx, rtc=True) as eufy:
            await eufy.async_login()
            # Fetched, not cached: the cache keeps no signaling inputs.
            await eufy.async_discover(refresh=True)
            if eufy.device_list_source != "fetched":
                raise CommunicationError("eufy did not send the device list; try again later")
            user_id = _user_id(eufy)
            for station, cameras in _live_view_targets(ctx.args, eufy.stations):
                listed = [camera.report for camera in cameras]
                device = station.device
                serial = render.fmt_serial(station.serial, False)
                header = text.station_header(
                    serial, device.product_code, device.main_sw_version, listed, limits
                )
                print(header, flush=True)
                report = await views.async_test_live_views(
                    station,
                    cameras,
                    user_id=user_id,
                    install_id=eufy.cache.openudid,
                    account_id=await eufy.cloud.async_get_station_owner_id(station.serial),
                    limits=limits,
                    progress=lambda event, listed=listed: print(  # type: ignore[misc]
                        text.progress(event, listed), flush=True
                    ),
                )
                reports.append(report)
                print(f"\n{text.result(report)}", flush=True)
    except Exception:
        if reports:  # the stations tested before the error
            await save()
        raise
    await save()
    return 0


def _live_views_file() -> Path:
    return Path(f"eufy-live-views-{int(time.time())}.json")


def _check_writable(path: Path) -> None:
    """Raise :class:`UsageError` when ``path`` cannot be written. Leaves a file there as it is,
    and none where there was none."""
    try:
        if path.is_file() or path.is_dir():
            with path.open("ab"):
                pass
        elif not path.exists():
            path.open("xb").close()
            path.unlink()
    except OSError as err:
        raise UsageError(f"cannot write the report to {path}: {err.strerror or err}") from err


def _view_limits(args: argparse.Namespace) -> ViewLimits:
    """The limits the options name; raises :class:`UsageError` for one out of range."""
    from ..rtc import live_views as views  # noqa: PLC0415 - the rtc package, on demand

    limits = views.ViewLimits(
        max_views=views.DEFAULT_VIEWS if args.max_views is None else args.max_views,
        seconds=views.DEFAULT_SECONDS if args.seconds is None else args.seconds,
        app_seconds=views.DEFAULT_APP_SECONDS if args.app_seconds is None else args.app_seconds,
    )
    if not 1 <= limits.max_views <= views.MAX_VIEWS:
        raise UsageError(f"--max-views must be 1-{views.MAX_VIEWS}")
    if limits.seconds > views.MAX_SECONDS:
        raise UsageError(f"--seconds must be at most {views.MAX_SECONDS:g}")
    if not 0 <= limits.app_seconds <= views.MAX_APP_SECONDS:
        raise UsageError(f"--app-seconds must be 0-{views.MAX_APP_SECONDS:g}")
    return limits


def _live_view_targets(
    args: argparse.Namespace, stations: Mapping[str, Station]
) -> list[tuple[Station, tuple[ViewCamera, ...]]]:
    """The stations to test, each with its cameras in order: the one named, else every one
    reached only over WebRTC, with the cameras named or all. Raises :class:`UsageError` when
    none is left or a named camera is behind none of them."""
    from ..rtc import live_views as views  # noqa: PLC0415 - the rtc package, on demand

    if args.serial:
        named = stations.get(args.serial.upper())
        if named is None:
            raise UsageError(f"no station {render.fmt_serial(args.serial, False)} on this account")
        chosen = [named]
    else:
        chosen = views.view_stations(stations.values())
    wanted = [serial.upper() for serial in args.cameras or ()]
    found = [(station, views.view_cameras(station, wanted)) for station in chosen]
    reached = {camera.device_sn for _, cameras in found for camera in cameras}
    if missing := [serial for serial in wanted if serial not in reached]:
        names = ", ".join(render.fmt_serial(serial, False) for serial in missing)
        raise UsageError(f"no camera this test can open: {names}")
    targets = [(station, cameras) for station, cameras in found if cameras]
    if not targets:
        raise UsageError(
            "this station has no camera the eufy app streams over WebRTC"
            if args.serial
            else "no station on this account is reached only over WebRTC and has cameras"
        )
    return targets


def _library_version() -> str | None:
    from importlib.metadata import PackageNotFoundError, version  # noqa: PLC0415

    try:
        return version("eufy-home-security")
    except PackageNotFoundError:
        return None


def _write_json(path: Path, value: object, *, private: bool) -> None:
    """Write ``value`` as indented JSON; ``private`` files are readable by the owner only
    and never written through a symbolic link (``OSError``)."""
    text = json.dumps(value, indent=2, default=str) + "\n"
    if not private:
        path.write_text(text, encoding="utf-8")
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        os.fchmod(fh.fileno(), 0o600)
        fh.write(text)


COMMANDS: dict[str, Callable[[Context], Coroutine[Any, Any, int]]] = {
    "discover": cmd_discover,
    "login": cmd_login,
    "devices": cmd_devices,
    "invites": cmd_invites,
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
