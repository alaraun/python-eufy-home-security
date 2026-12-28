"""Which WebRTC call carries a live command, as the eufy app's command sender decides it.

Behind a station the eufy app reaches over WebRTC, a camera's live commands go either on
the command route of the camera's live call (RTCP APP packets on the media call) or as a
COMMAND message on the data channel of the station's data call. The product's handler
marks each command (``rtcSendRoute``: 1 the live call, 0 the data channel); the app's
command sender then decides per command and per station, which is the RTC client:

- a 1350 command object goes on the live call when marked so, or when its ``cmd`` is the
  live open or stop (1003, 1004) and the station is one of :data:`LIVE_CALL_STATIONS`;
  else on the data channel;
- a 1700 with sub-command 1000 to 1002 (a live open, a talkback start or stop) goes on the
  live call when marked so or when the station takes live commands there at its firmware
  (:data:`LIVE_COMMAND_FIRMWARE`); one with sub-command 6001 (an event playback) when
  marked so or when the station is one of :data:`EVENT_CALL_STATIONS`; any other 1700 on
  the data channel;
- a bare 1004 (live stop) goes on the live call when marked so or when the station is one
  of :data:`SOLO_STATIONS` (or :data:`KEYED_SOLO_STATIONS` at the firmware from which it
  seals commands, :func:`seals_commands`); else on the data channel;
- a bare 1005 or 1006 (talkback start, stop) goes on the live call only when marked so,
  whatever the station; the 1700 forms (sub-commands 1001 and 1002) follow the live open's
  rule above.

A command outside these is not decided here (:class:`~..exceptions.UnsupportedError`). The
app sends a command past a size bound another way; live commands stay far below it, and
the bound is not ported.

On either call a command with a body is sealed (:mod:`..rtc.command`) only where the
station seals commands at its firmware (:func:`seals_commands`, the station rule of
:func:`~..rtc.config.commands_encrypted`); elsewhere, and without a body, it goes clear.
Pure lookups: no I/O. Declared (eufy app).
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from ..exceptions import UnsupportedError
from ..p2p.xzyh import FrameType
from ..rtc.config import commands_encrypted, firmware_number
from .recipes import RecipeCommand, SubCommand


class RtcCommandRoute(StrEnum):
    """The WebRTC call a command rides."""

    LIVE_CALL = "live_call"
    """The command route of the camera's live call (RTCP APP on the media call)."""
    DATA_CALL = "data_call"
    """A COMMAND message on the data channel of the station's data call."""


HANDLER_LIVE_CALL: Final = 1
"""A handler's ``rtcSendRoute`` that names the live call; 0 names the data channel."""
HANDLER_MARKS: Final = frozenset({0, HANDLER_LIVE_CALL})
"""The ``rtcSendRoute`` values the rule takes."""

SOLO_STATIONS: Final = frozenset(
    {"T8180", "T8172", "T8215", "T8170", "T86C1", "T8174", "T8L60", "T8217", "T8404"}
)
"""RTC clients whose bare live stop always rides the live call."""
KEYED_SOLO_STATIONS: Final = frozenset({"T8223", "T8224"})
"""RTC clients that join :data:`SOLO_STATIONS` at the firmware from which they seal
commands (:func:`seals_commands`)."""
LIVE_CALL_STATIONS: Final = SOLO_STATIONS | {"T8030", "T8N00", "T9000", "T7000", "T8040"}
"""RTC clients whose 1350 live open and stop always ride the live call."""
LIVE_COMMAND_FIRMWARE: Final[Mapping[str, int]] = MappingProxyType(
    {"T8223": 3375, "T8224": 3475, "T8030": 3742}
)
"""RTC clients that take a 1700 live open on the live call, above the firmware number
(the version's digits read as one number, 3.7.4.3 as 3743)."""

EVENT_CALL_STATIONS: Final = frozenset({"T8N00", "T9000", "T7000"})
"""RTC clients whose 1700 event playback (sub-command 6001) always rides the live call."""
LIVE_SUBS: Final = range(1000, 1003)
"""The 1700 sub-commands the rule routes as live commands."""
EVENT_SUB: Final = 6001
"""The 1700 sub-command of an event playback."""
TALK_COMMANDS: Final = frozenset({FrameType.START_TALKBACK, FrameType.STOP_TALKBACK})
"""The bare talkback start and stop."""


def _client(station_sn: str) -> str:
    return station_sn[:5].upper()


def seals_commands(station_sn: str, firmware: str | None) -> bool:
    """Whether the RTC client ``station_sn`` seals the commands with a body it sends at
    ``firmware`` (its ``main_sw_version``; :func:`~..rtc.config.commands_encrypted`)."""
    return commands_encrypted(_client(station_sn), firmware_number(firmware))


def is_solo(station_sn: str, firmware: str | None) -> bool:
    """Whether the RTC client ``station_sn`` is its own camera at ``firmware``: it takes a
    bare live stop on the live call, and ends the frames of a 1350 live open with channel 0
    (:func:`~..rtc.live_call.rtc_open_command`)."""
    code = _client(station_sn)
    return code in SOLO_STATIONS or (
        code in KEYED_SOLO_STATIONS and seals_commands(station_sn, firmware)
    )


def takes_live_command(station_sn: str, firmware: str | None) -> bool:
    """Whether the RTC client ``station_sn`` takes a 1700 live open on the live call at
    ``firmware``."""
    bound = LIVE_COMMAND_FIRMWARE.get(_client(station_sn))
    return bound is not None and (firmware_number(firmware) or 0) > bound


def command_route(
    *,
    station_sn: str,
    firmware: str | None,
    cmd: int,
    sub_cmd: int | None,
    mark: int,
) -> RtcCommandRoute:
    """The call that carries the command ``cmd``/``sub_cmd`` whose handler mark is
    ``mark`` (``rtcSendRoute``) on the RTC client ``station_sn`` (the station) at
    ``firmware``. Raises :class:`~..exceptions.UnsupportedError` for a mark or a command
    the rule does not decide."""
    if mark not in HANDLER_MARKS:
        raise UnsupportedError(f"rtcSendRoute {mark!r} is not a route the rule knows")
    marked = mark == HANDLER_LIVE_CALL
    if cmd == RecipeCommand.SET_PAYLOAD:
        live = sub_cmd in (SubCommand.START_LIVE_STREAM, RecipeCommand.STOP_LIVE_STREAM) and (
            _client(station_sn) in LIVE_CALL_STATIONS
        )
        on_live_call = marked or live
    elif cmd == RecipeCommand.DOORBELL_PAYLOAD:
        if sub_cmd is None:
            raise UnsupportedError("no route rule for a 1700 without a sub-command")
        if sub_cmd == EVENT_SUB:
            on_live_call = marked or _client(station_sn) in EVENT_CALL_STATIONS
        else:
            on_live_call = sub_cmd in LIVE_SUBS and (
                marked or takes_live_command(station_sn, firmware)
            )
    elif cmd == RecipeCommand.STOP_LIVE_STREAM and sub_cmd is None:
        on_live_call = marked or is_solo(station_sn, firmware)
    elif cmd in TALK_COMMANDS and sub_cmd is None:
        on_live_call = marked
    else:
        raise UnsupportedError(f"no route rule for command {cmd}/{sub_cmd}")
    return RtcCommandRoute.LIVE_CALL if on_live_call else RtcCommandRoute.DATA_CALL


__all__ = [
    "EVENT_CALL_STATIONS",
    "EVENT_SUB",
    "HANDLER_LIVE_CALL",
    "HANDLER_MARKS",
    "KEYED_SOLO_STATIONS",
    "LIVE_CALL_STATIONS",
    "LIVE_COMMAND_FIRMWARE",
    "LIVE_SUBS",
    "SOLO_STATIONS",
    "TALK_COMMANDS",
    "RtcCommandRoute",
    "command_route",
    "is_solo",
    "seals_commands",
    "takes_live_command",
]
