"""Command-line grammar: the argparse tree, defaults and credential lookup."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from pathlib import Path

from ..cloud.const import REGIONS
from ..p2p.pppp import BROADCAST, DISCOVERY_PORT, LAN_DISCOVERY_TIMEOUT

PROG = "eufy-security"
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130
MAX_DAYS = 36500
MAX_PORT = 65535
ENV_EMAIL = "EUFY_EMAIL"
ENV_PASSWORD = "EUFY_PASSWORD"  # noqa: S105 - the variable's name, not a secret


class UsageError(Exception):
    """The command line asks for something that cannot be done as stated (exit 2)."""


def _config_dir(env: Mapping[str, str]) -> Path:
    """``$XDG_CONFIG_HOME/eufy-security`` (``~/.config`` when unset)."""
    base = env.get("XDG_CONFIG_HOME") or str(Path("~/.config").expanduser())
    return Path(base) / PROG


def default_store_path(env: Mapping[str, str]) -> Path:
    """``$XDG_CONFIG_HOME/eufy-security/cache.json`` (``~/.config`` when unset)."""
    return _config_dir(env) / "cache.json"


def _add_global_options(parser: argparse.ArgumentParser, *, suppress: bool) -> None:
    """Options accepted before and after the subcommand.

    The subcommand copies default to SUPPRESS so they only override the
    top-level value when actually given.
    """

    def default(value: object) -> object:
        return argparse.SUPPRESS if suppress else value

    group = parser.add_argument_group("global options")
    group.add_argument(
        "--email", default=default(None), help=f"account e-mail (default: ${ENV_EMAIL})"
    )
    group.add_argument(
        "--store",
        type=Path,
        default=default(None),
        help="session cache file (default: $XDG_CONFIG_HOME/eufy-security/cache.json)",
    )
    group.add_argument(
        "--country",
        default=default(""),
        help=(
            "login country, ISO 3166 code such as DE; more codes, comma-separated, add"
            " extra countries (default: the host's IP country)"
        ),
    )
    group.add_argument(
        "--region",
        choices=REGIONS,
        default=default(None),
        help="log the login country in on this cloud region (default: its home region)",
    )
    group.add_argument(
        "--station",
        metavar="SN",
        default=default(None),
        help="station serial or name (default: the account's only station)",
    )
    group.add_argument(
        "--host",
        metavar="IP",
        default=default(None),
        help="station LAN address, skipping the broadcast (for routed or filtered networks)",
    )
    group.add_argument(
        "--local-port",
        metavar="N",
        type=int,
        default=default(0),
        help="pin the selected station's local UDP port so a firewall can admit its replies "
        "(default: ephemeral)",
    )
    group.add_argument(
        "--rtc",
        action="store_true",
        default=default(False),
        help="reach a station the eufy app reaches only over WebRTC over the library's "
        "WebRTC link, which eufy's signaling server sets up and eufy's relay may carry "
        "(needs the 'rtc' extra; verified on a HomeBase 3 for reading parameters and "
        "storage only)",
    )
    group.add_argument(
        "--redact-serials",
        action="store_true",
        default=default(False),
        help="mask serial numbers in human output, e.g. before sharing it (full by default)",
    )
    group.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=default(0),
        help="log INFO (-v) or DEBUG (-vv) to stderr",
    )
    group.add_argument(
        "--wire",
        action="store_true",
        default=default(False),
        help="also log hexdumps of every datagram and cloud request",
    )
    group.add_argument(
        "--secrets",
        action="store_true",
        default=default(False),
        help="log passwords, tokens, cipher and session keys in clear (with -vv); "
        "never share such a log",
    )


def _add_setting_target(sub: argparse.ArgumentParser) -> None:
    """``--device SN | --channel N``: the device a setting belongs to (none: the station)."""
    target = sub.add_mutually_exclusive_group()
    target.add_argument("--device", metavar="SN", help="paired device serial to address")
    target.add_argument(
        "--channel",
        metavar="N",
        type=int,
        help="station channel to address (255 or none: the station itself)",
    )


def build_parser() -> argparse.ArgumentParser:
    """The full ``eufy-security`` argument parser.

    The password is deliberately not an option: it comes from ``$EUFY_PASSWORD``
    or a prompt, never from the command line (shell history, ``ps``).
    """
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="eufy Security from the command line: local P2P to the HomeBase, "
        "the eufy cloud, and push events.",
        epilog=f"The password is read from ${ENV_PASSWORD} or prompted for.",
    )
    _add_global_options(parser, suppress=False)
    commands = parser.add_subparsers(dest="command", metavar="COMMAND", required=True)

    def command(name: str, help_text: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=help_text, description=help_text)
        _add_global_options(sub, suppress=True)
        return sub

    discover = command("discover", "list stations answering a LAN broadcast (no login)")
    discover.add_argument(
        "--broadcast", default=BROADCAST, help=f"address to search (default {BROADCAST})"
    )
    discover.add_argument(
        "--port",
        type=int,
        default=DISCOVERY_PORT,
        help=f"UDP port to search (default {DISCOVERY_PORT})",
    )
    discover.add_argument(
        "--timeout",
        type=float,
        default=LAN_DISCOVERY_TIMEOUT,
        help=f"seconds to listen (default {LAN_DISCOVERY_TIMEOUT:g})",
    )

    command("login", "log in (answering an e-mailed code or captcha) and cache the session")
    devices = command("devices", "list the account's devices and their catalog support")
    devices.add_argument(
        "--rescan-regions",
        action="store_true",
        help="also ask the cloud regions that listed no devices last time",
    )
    invites = command("invites", "list the invitations sent to the account, or accept one")
    invites.add_argument("action", nargs="?", choices=("list", "accept"), default="list")
    invites.add_argument(
        "invite", nargs="?", metavar="ID", help="for accept: the invitation's ID from the list"
    )
    invites.add_argument(
        "--code",
        help="for accept: the code the inviter shared, when the list says one is needed "
        "(default: prompt)",
    )
    command("network", "each station's LAN path and what a firewall must allow")
    mqtt = command("mqtt", "the account's MQTT devices (Wi-Fi locks); --connect checks the broker")
    mqtt.add_argument("action", nargs="?", choices=("check",), default="check")
    mqtt.add_argument(
        "--device",
        metavar="SN",
        action="append",
        dest="devices",
        help="only this MQTT device (repeatable; default: every MQTT device)",
    )
    mqtt.add_argument(
        "--connect",
        action="store_true",
        help="fetch the certificate, connect and subscribe the answer topics; never publishes",
    )
    mqtt.add_argument(
        "--connect-empty",
        action="store_true",
        help="with --connect on an account without MQTT devices: connect, subscribing nothing",
    )
    mqtt.add_argument(
        "--seconds",
        type=float,
        default=10.0,
        help="with --connect: seconds to listen after subscribing (default 10)",
    )

    status = command("status", "station snapshot: guard mode, firmware, sub-devices")
    shape = status.add_mutually_exclusive_group()
    shape.add_argument("--json", action="store_true", help="machine-readable output")
    shape.add_argument("--raw", action="store_true", help="every parameter, with names, per device")
    shape.add_argument(
        "--received",
        action="store_true",
        help="the parameter dump's JSON objects as decrypted, every key (carries identifiers)",
    )

    command("coverage", "where the model settings and the station's dump disagree")

    storage = command("storage", "disk and eMMC use, temperature and health (read-only)")
    storage.add_argument("--json", action="store_true", help="machine-readable output")

    guard = command("guard", "read or set the guard mode")
    guard.add_argument("action", nargs="?", choices=("get", "set"), default="get")
    guard.add_argument(
        "mode",
        nargs="?",
        help=(
            "for set: away, home, schedule, custom_1..3, geofence, disarmed (also: off), or a "
            "numeric code (6: the Off mode of a station with a keypad)"
        ),
    )

    settings = command("settings", "list a model's settings, or the per-mode settings (no login)")
    settings.add_argument(
        "--model",
        metavar="PN",
        help="list the settings of product code PN, e.g. T8160, from its bundled file",
    )

    read = command("get", "read a setting of the station or of one of its devices")
    read.add_argument("key", help="setting key of the addressed device's model")
    _add_setting_target(read)

    setting = command("set", "write a setting of the station or of one of its devices")
    setting.add_argument("key", help="setting key of the addressed device's model")
    setting.add_argument("value", help="the setting's value (a number, true/false or text)")
    _add_setting_target(setting)

    events = command("events", "the station's own event records")
    events.add_argument("--days", type=int, default=7, help="how far back (default 7)")
    events.add_argument(
        "--table", default="history_record_info", help="event table (default history_record_info)"
    )
    events.add_argument("--count", type=int, default=100, help="max records (default 100)")
    events.add_argument(
        "--device",
        metavar="SN",
        action="append",
        dest="devices",
        help="only this device (repeatable; default: every paired device)",
    )
    events.add_argument(
        "--media-only", action="store_true", help="only records with a file to fetch"
    )
    events.add_argument("--json", action="store_true", help="print the raw records")

    history = command(
        "history", "the station's full history list (all devices; the app's own query)"
    )
    history.add_argument("--days", type=int, default=7, help="how far back (default 7)")
    history.add_argument("--count", type=int, default=100, help="max records (default 100)")
    history.add_argument(
        "--media-only", action="store_true", help="only records with a file to fetch"
    )
    history.add_argument("--json", action="store_true", help="print the raw records")

    persons = command(
        "persons", "the AI face/person library (recognised people and their pictures)"
    )
    persons.add_argument(
        "--kind",
        choices=("people", "faces", "bodies"),
        default="people",
        help="people (default), their face pictures, or body/re-ID pictures",
    )
    persons.add_argument("--count", type=int, default=200, help="max entries (default 200)")
    persons.add_argument("--json", action="store_true", help="print the raw rows")

    image = command("image", "download a still off the station by its path")
    image.add_argument("path", help="an event's thumb_path or crop_path")
    image.add_argument("--out", required=True, type=Path, help="file to write")

    def media_target(sub: argparse.ArgumentParser) -> None:
        target = sub.add_mutually_exclusive_group(required=True)
        target.add_argument("--device", metavar="SN", help="camera serial")
        target.add_argument("--channel", metavar="N", type=int, help="camera station channel")

    live = command("live", "record a camera's live video and audio (wakes a battery camera)")
    media_target(live)
    live.add_argument(
        "--seconds", type=float, default=10.0, help="seconds after the first frame (default 10)"
    )
    live.add_argument(
        "--preset",
        metavar="N",
        type=int,
        help="turn a pan/tilt camera to stored slot N first (needs --device)",
    )
    live.add_argument(
        "--out",
        required=True,
        type=Path,
        help="output prefix: writes PREFIX.hevc (or .h264) and PREFIX.aac",
    )

    recording = command("recording", "save a stored recording off the station's disk")
    recording.add_argument(
        "path", help="the recording's .zxvideo or native .dat path (from an event)"
    )
    media_target(recording)
    recording.add_argument(
        "--download", action="store_true", help="use the download command (1024), not playback"
    )
    recording.add_argument(
        "--out",
        required=True,
        type=Path,
        help="output prefix: writes PREFIX.hevc (or .h264) and PREFIX.aac",
    )

    snapshot = command(
        "snapshot", "one full-resolution keyframe, HEVC or H.264 (live, or a recording's)"
    )
    media_target(snapshot)
    snapshot.add_argument(
        "--recording", metavar="PATH", help="take the recording's first keyframe (no camera wake)"
    )
    snapshot.add_argument("--out", required=True, type=Path, help="file to write (.hevc or .h264)")

    quick = command(
        "quick-response", "list a doorbell's quick responses, or play one on the doorbell"
    )
    quick.add_argument("action", nargs="?", choices=("list", "play"), default="list")
    quick.add_argument("--device", metavar="SN", required=True, help="the doorbell's serial")
    quick.add_argument(
        "--voice", metavar="ID", type=int, help="for play: the response's id from the list"
    )
    quick.add_argument("--json", action="store_true", help="for list: machine-readable output")

    alarm = command(
        "device-alarm", "list a device's own alarm choices (siren, light), or start or stop one"
    )
    alarm.epilog = (
        "trigger and stop sound or silence the device. To record what the station answers, "
        f"add the global -vv --wire: {PROG} -vv --wire device-alarm trigger --device SN "
        "2> alarm.log (without --secrets the log carries no secret or identifier)."
    )
    alarm.add_argument(
        "action",
        nargs="?",
        choices=("list", "trigger", "stop"),
        default="list",
        help="list the choices (default), or start or stop one",
    )
    alarm.add_argument("--device", metavar="SN", required=True, help="the device's serial")
    alarm.add_argument(
        "--choice",
        metavar="N",
        type=int,
        help="for trigger and stop: the choice's number from the list (default: the one the "
        "eufy app preselects)",
    )
    alarm.add_argument("--json", action="store_true", help="machine-readable output")

    diagnose = command(
        "diagnose",
        "reports for testers (need the rtc extra): `rtc` probes the station's WebRTC link, "
        "read-only; `live-views` opens live views of several cameras at once and counts them",
    )
    diagnose.add_argument("kind", choices=("rtc", "live-views"), help="what to diagnose")
    diagnose.add_argument(
        "serial",
        nargs="?",
        metavar="SERIAL",
        help="one station's serial, whatever its route (default: every station the eufy app "
        "reaches over WebRTC; live-views: only over WebRTC and with cameras behind it)",
    )
    diagnose.add_argument(
        "--seconds",
        type=float,
        default=None,
        help="rtc: how long to record what the station sends unasked (default 60); "
        "live-views: how long to count pictures after each new view (default 30)",
    )
    diagnose.add_argument(
        "--probe-kinds",
        action="store_true",
        help="rtc: also place one call of each older kind (1, 3, 4), recording only the answer "
        "codes",
    )
    diagnose.add_argument(
        "--max-views",
        type=int,
        default=None,
        metavar="N",
        help="live-views: open at most N views together (default 5, at most 6)",
    )
    diagnose.add_argument(
        "--camera",
        metavar="SN",
        action="append",
        dest="cameras",
        help="live-views: open this camera (repeatable, in this order; default: every camera of "
        "the station, those with a battery last)",
    )
    diagnose.add_argument(
        "--app-seconds",
        type=float,
        default=None,
        metavar="N",
        help="live-views: how long to keep the views open for a try in the eufy app (default "
        "60; 0: no such try)",
    )
    diagnose.add_argument(
        "--yes", action="store_true", help="live-views: start without the question"
    )
    diagnose.add_argument(
        "--out",
        type=Path,
        default=None,
        help="the JSON report to write (default eufy-rtc-diagnose-<unix time>.json or "
        "eufy-live-views-<unix time>.json); rtc: with --secrets the raw values go to "
        "<name>.secrets.json next to it",
    )

    monitor = command("monitor", "print events as they arrive, until Ctrl+C")
    monitor.add_argument("--no-push", action="store_true", help="skip cloud push (FCM)")
    monitor.add_argument("--no-p2p", action="store_true", help="skip local station sessions")
    monitor.add_argument("--json", action="store_true", help="one JSON object per line")
    return parser


def _diagnose_problem(args: argparse.Namespace) -> str | None:
    """What is wrong with the options of one ``diagnose`` kind given to the other."""
    if args.kind == "live-views":
        return "diagnose live-views takes no --probe-kinds" if args.probe_kinds else None
    if args.max_views is not None or args.cameras or args.app_seconds is not None or args.yes:
        return "--max-views, --camera, --app-seconds and --yes belong to diagnose live-views"
    return None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse ``argv`` and apply cross-option rules (argparse exits 2 on violations)."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "guard":
        if args.action == "set" and not args.mode:
            parser.error("guard set needs a MODE")
        if args.action == "get" and args.mode:
            parser.error("guard get takes no MODE")
    if args.command == "invites":
        if args.action == "accept" and not args.invite:
            parser.error("invites accept needs an ID")
        if args.action == "list" and (args.invite or args.code):
            parser.error("invites list takes no ID or --code")
    if args.command == "quick-response":
        from ..devices.quick_response import VOICE_IDS  # noqa: PLC0415 - the range's one definition

        if args.action == "play" and args.voice is None:
            parser.error("quick-response play needs --voice ID")
        if args.action == "list" and args.voice is not None:
            parser.error("quick-response list takes no --voice")
        if args.voice is not None and args.voice not in VOICE_IDS:
            parser.error("quick-response --voice must be a 32-bit integer")
    if args.command == "device-alarm":
        from ..devices.device_alarm import DeviceAlarm  # noqa: PLC0415 - the one definition

        if args.action == "list" and args.choice is not None:
            parser.error("device-alarm list takes no --choice")
        if args.choice is not None and args.choice not in {a.value for a in DeviceAlarm}:
            named = ", ".join(f"{a.value} ({a.name})" for a in DeviceAlarm)
            parser.error(f"device-alarm --choice must be one of {named}")
    if args.command == "diagnose" and (problem := _diagnose_problem(args)) is not None:
        parser.error(problem)
    if args.command == "monitor" and args.no_push and args.no_p2p:
        parser.error("--no-push and --no-p2p together leave nothing to monitor")
    if not 0 <= args.local_port <= MAX_PORT:
        parser.error(f"--local-port must be 0-{MAX_PORT}")
    if getattr(args, "days", None) is not None and not 1 <= args.days <= MAX_DAYS:
        parser.error(f"--days must be 1-{MAX_DAYS}")
    for option in ("count", "seconds", "timeout"):
        value = getattr(args, option, None)
        if value is not None and value <= 0:
            parser.error(f"--{option} must be greater than 0")
    return args
