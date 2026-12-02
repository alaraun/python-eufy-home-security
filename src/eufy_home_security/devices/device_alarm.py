"""A device's own siren and light, sent as the eufy app's handler sends them (generated data).

``_device_alarm_data.py`` is written by ``scripts/gen_device_alarm.py`` from the product
handlers and thing descriptions the eufy app runs. A product is listed when its thing
description declares ``set_alarm_type`` (or a ``__v`` form of it); per connect type the
table holds each alarm choice the app offers there (the identifier's enum, the
HomeBase-alarm choice aside) with the command and payload the handler sends to start it
and to stop it, and the choice the app preselects. The handler picks the command per
request: SET_TONE_FILE (1201) is the station's alarm tone, confirmed by an alarm-tone
frame; any other command (SET_DEVS_TONE_FILE (1202) on a camera, a siren accessory's
alarm test (1826) and stop (1871 or 61017)) goes on the device's channel and is
confirmed by a device-siren frame (``0x04B2``) on that channel. A device whose start
requests use neither tone command (:attr:`DeviceAlarms.alarm_test`) runs the app's short
alarm test of an accessory, sent with the app's body for it and completed on the
station's receipt. Start and stop may use different commands. **[declared: eufy app]**;
see docs/protocol/commands.md, *Device siren*. Pure lookups: no I/O.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum
from types import MappingProxyType
from typing import Any, Final

from ..p2p.messages import CMD_SET_DEVS_TONE_FILE, CMD_SET_TONE_FILE
from ._device_alarm_data import DEVICE_ALARMS
from .recipes import ConnectType
from .types import MODELS, SENSOR_CATEGORY

__all__ = [
    "ALARM_IDENTIFIER",
    "CHANNEL_SLOT",
    "HOMEBASE_CHOICE",
    "TONE_COMMANDS",
    "USER_NAME_SLOT",
    "AlarmRequest",
    "DeviceAlarm",
    "DeviceAlarms",
    "device_alarms",
    "frames_read_by_type",
    "render",
]

ALARM_IDENTIFIER: Final = "set_alarm_type"
"""The thing-description property behind the app's alarm button."""
TONE_COMMANDS: Final = frozenset({CMD_SET_TONE_FILE, CMD_SET_DEVS_TONE_FILE})
"""SET_TONE_FILE and SET_DEVS_TONE_FILE: the commands a handler may also name without the
1350 wrapper; they are sent in a 1350 frame either way."""
CHANNEL_SLOT: Final = "$channel"
"""A payload value the device's channel fills."""
USER_NAME_SLOT: Final = "$user_name"
"""A payload value the session's user name fills (the app sends its nickname)."""


class DeviceAlarm(IntEnum):
    """An alarm choice of the app's alarm button: the thing description's enum value."""

    SOUND = 0
    LIGHT = 1
    SOUND_AND_LIGHT = 2


#: The enum value of the choice that sounds the station instead (not a device alarm).
HOMEBASE_CHOICE: Final = 3


@dataclass(frozen=True, slots=True)
class AlarmRequest:
    """One command the handler sends: ``command`` with the payload template ``params``."""

    command: int
    params: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class DeviceAlarms:
    """The alarm choices a device offers under one connect type."""

    default: DeviceAlarm
    """The choice the app preselects (the thing description's default)."""
    start: Mapping[DeviceAlarm, AlarmRequest]
    stop: Mapping[DeviceAlarm, AlarmRequest]

    @property
    def choices(self) -> tuple[DeviceAlarm, ...]:
        """The offered choices, in enum order."""
        return tuple(sorted(self.start))

    @property
    def station_tone(self) -> bool:
        """Whether every start request is SET_TONE_FILE: the alarm is the station's
        alarm tone, reported by its alarm-tone frames on whichever channel; otherwise
        the device-siren frame on the device's channel reports it."""
        return all(r.command == CMD_SET_TONE_FILE for r in self.start.values())

    @property
    def alarm_test(self) -> bool:
        """Whether there are start requests and none is a tone command
        (:data:`TONE_COMMANDS`): the alarm is the app's short alarm test of an accessory
        (a siren, a sensor), started and stopped with the accessory's own commands. Its
        requests carry the ``transaction`` inside ``payload``, and the station's receipt
        is the app's result for them."""
        starts = self.start.values()
        return bool(starts) and not any(r.command in TONE_COMMANDS for r in starts)

    def choice_for(self, event_type: int | None) -> DeviceAlarm | None:
        """The one choice whose start request sends ``event_type`` as its ``type``; None
        when none or several do, and for None."""
        if event_type is None:
            return None
        found = [c for c, r in self.start.items() if r.params.get("type") == event_type]
        return found[0] if len(found) == 1 else None


def _request(raw: Any) -> AlarmRequest:
    command, params = raw
    if type(command) is not int or not isinstance(params, dict):
        raise ValueError(f"not a device alarm request: {raw!r}")
    return AlarmRequest(command, MappingProxyType(dict(params)))


def _alarms(raw: Mapping[str, Any]) -> DeviceAlarms:
    choices = raw["choices"]
    return DeviceAlarms(
        default=DeviceAlarm(raw["default"]),
        start=MappingProxyType({DeviceAlarm(c): _request(r[0]) for c, r in choices.items()}),
        stop=MappingProxyType({DeviceAlarm(c): _request(r[1]) for c, r in choices.items()}),
    )


_TABLE: Final[Mapping[str, Mapping[ConnectType, DeviceAlarms]]] = MappingProxyType(
    {
        code: MappingProxyType(
            {ConnectType(kind): _alarms(entry) for kinds, entry in groups for kind in kinds}
        )
        for code, groups in DEVICE_ALARMS.items()
    }
)


def device_alarms(product_code: str | None, connect: ConnectType) -> DeviceAlarms | None:
    """The alarm choices of ``product_code`` under ``connect``; None when the app offers
    the device no alarm of its own there (no such property, or no choice whose handler
    builds a start and a different stop)."""
    if product_code is None:
        return None
    return _TABLE.get(product_code.upper(), {}).get(connect)


def frames_read_by_type(product_code: str | None) -> bool:
    """Whether the eufy app reads the device-siren frames (``0x04B2``) of
    ``product_code`` by their event type alone, not their time left: a model it files
    under :data:`~.types.SENSOR_CATEGORY` (a siren, a sensor)."""
    model = None if product_code is None else MODELS.get(product_code.upper())
    return model is not None and SENSOR_CATEGORY in model.categories


def render(params: Mapping[str, Any], *, channel: int) -> dict[str, Any]:
    """A payload template with :data:`CHANNEL_SLOT` filled; :data:`USER_NAME_SLOT` stays
    for the session to fill."""
    return {k: channel if v == CHANNEL_SLOT else v for k, v in params.items()}
