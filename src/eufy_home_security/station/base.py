"""Helpers the modules of the ``station`` package share."""

from __future__ import annotations

import logging
from typing import Final, NamedTuple

from .._logging import LogThrottle, redact_serial
from ..cloud.models import CloudDevice
from ..devices.types import addressed_as_station
from ..models import STATION_CHANNEL, ValueSource

_LOGGER = logging.getLogger(__name__)
_THROTTLE = LogThrottle()

_NOT_PAIRED: Final = "the device is not paired to this station"


def own_channel(device: CloudDevice) -> int | None:
    """The channel a standalone station's own block is filed under (its
    ``device_channel``, 0 when the cloud gives none); None for a hub."""
    if not device.is_standalone:
        return None
    return 0 if device.channel is None else device.channel


#: The channel the eufy app names for a device whose cloud entry carries no
#: ``device_channel``.
MISSING_CHANNEL: Final = -1


def command_channel(device: CloudDevice) -> int:
    """The channel a command to the station ``device`` itself names (subheader byte 2,
    and a 1350 body's ``mChannel``), as the eufy app picks it: 255 for a model it
    addresses as a station (:func:`~..devices.types.addressed_as_station`), else the
    device's own ``device_channel``, :data:`MISSING_CHANNEL` when the cloud gives none
    or one outside -1 to 255 (warned, throttled).
    """
    if addressed_as_station(device.device_sn):
        return STATION_CHANNEL
    channel = device.channel
    if channel is None:
        return MISSING_CHANNEL
    if not MISSING_CHANNEL <= channel <= STATION_CHANNEL:
        if _THROTTLE.should_log(("command channel", device.device_sn, channel)):
            _LOGGER.warning(
                "%s: the cloud lists device_channel %d, outside -1 to 255; commands to it "
                "name %d, as for a device without one",
                redact_serial(device.device_sn),
                channel,
                MISSING_CHANNEL,
            )
        return MISSING_CHANNEL
    return channel


class ParamReport(NamedTuple):
    """A device's value of one parameter as last reported (``Station._param_report``)."""

    value: str
    source: ValueSource
    at: float | None
    """Epoch seconds the value dates from: its arrival over P2P, or the cloud's upload
    time of its copy; None when the cloud gives none."""
