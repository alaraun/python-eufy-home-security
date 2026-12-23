"""Whether eufy lists a device as online, by the eufy app's rule (declared, eufy app).

Read from device-list records, never from a station's merged parameters: the cloud's own status
(:data:`~..models.PARAM_HUB_STATUS`) can have an update time of 0, and those are ordered by it.
See docs/protocol/cloud.md § Online status.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Final

from ..exceptions import ModelDataError
from ..models import (
    DEV_STATUS_ONLINE,
    PARAM_DEV_STATUS,
    PARAM_HUB_STATUS,
    PARAM_OUTDOOR_MODE,
)
from .model_settings import settings_of
from .recipes import connect_type

if TYPE_CHECKING:
    from ..cloud.models import CloudDevice

ONLINE_TEXTS: Final = frozenset({"1", "true", "TRUE"})
"""The status values that mean online, as the eufy app reads them; any other is offline."""
CONNECT_TYPE_SETTING: Final = "device_to_hb_connect_type"
"""The setting of a model that reaches its station over more than one link; 0 is the link its
station serves."""


class OnlineSource(StrEnum):
    """What a device's online reading came from."""

    CLOUD = "cloud"
    """The status in a device list fetched in this run."""
    MQTT = "mqtt"
    """A message the device sent over the MQTT broker (:data:`~..mqtt.locks.SIGNS_OF_LIFE`)."""
    PUSH = "push"
    """A cloud push the device caused."""
    SESSION = "session"
    """A P2P or WebRTC session with the device, its handshake answered, whatever used it."""


@dataclass(frozen=True, slots=True, kw_only=True)
class OnlineReading:
    """Whether a device is online (:meth:`~..client.EufySecurity.device_online`).

    ``code`` is the offline reason of the device's own status (a value above 1, which the eufy
    app does not name), None without one. ``observed_at`` is the epoch time in seconds the
    reading dates from: when the list was asked for, or when the device was heard. It takes no
    part in equality.
    """

    online: bool
    source: OnlineSource
    observed_at: float = field(compare=False)
    code: int | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ListedOnline:
    """What one device list says; ``code`` as in :class:`OnlineReading`."""

    online: bool
    code: int | None = None


def listed_online(device: CloudDevice, listed: Mapping[str, CloudDevice]) -> ListedOnline | None:
    """What the records of ``listed`` (by serial) say about ``device``, one of them.

    A device that is its own station is online by its own ``PARAM_HUB_STATUS``. A paired one is
    by its own ``PARAM_DEV_STATUS`` and its station's ``PARAM_HUB_STATUS`` together, or by its
    own alone when it reaches the station over another link (:func:`hub_connect_type`). None
    when the list does not tell: a status that is missing or empty, a station that is not
    listed, a link type that cannot be read, or a device in outdoor mode (reached directly).
    Reads the model's bundled settings: load them off the event loop first.
    """
    if _value(device, PARAM_OUTDOOR_MODE) == "1":
        return None
    if device.station_sn in (None, device.device_sn):
        online = _flag(device, PARAM_HUB_STATUS)
    else:
        online = _paired_online(device, listed.get(device.station_sn or ""))
    if online is None:
        return None
    return ListedOnline(online=online, code=None if online else _offline_code(device))


def _paired_online(device: CloudDevice, station: CloudDevice | None) -> bool | None:
    own = _flag(device, PARAM_DEV_STATUS)
    connect = hub_connect_type(device)
    if connect is None:
        return None
    if connect != 0:
        return own
    hub = None if station is None else _flag(station, PARAM_HUB_STATUS)
    return None if hub is None else own and hub  # an own status not listed stays None


def hub_connect_type(device: CloudDevice) -> int | None:
    """The link the paired ``device`` reaches its station over: 0 for its station's own, also
    for a model without the setting; None when the record or the library cannot tell."""
    connect = connect_type(device.station_sn, device.device_sn)
    try:
        setting = settings_of(device.product_code or "", connect).get(CONNECT_TYPE_SETTING)
    except ModelDataError:
        return None
    if setting is None:
        return 0
    return None if setting.read_param is None else _number(_value(device, setting.read_param))


def _offline_code(device: CloudDevice) -> int | None:
    code = _number(_value(device, PARAM_DEV_STATUS))
    return code if code is not None and code > DEV_STATUS_ONLINE else None


def _value(device: CloudDevice, param_id: int) -> str | None:
    """The record's value of ``param_id``; None when missing or blank."""
    value = next((p.value for p in device.cloud_params if p.param_id == param_id), "")
    return value if value.strip() else None


def _flag(device: CloudDevice, param_id: int) -> bool | None:
    value = _value(device, param_id)
    return None if value is None else value in ONLINE_TEXTS


def _number(value: str | None) -> int | None:
    try:
        return None if value is None else int(value)
    except ValueError:
        return None
