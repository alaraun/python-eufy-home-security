"""Doorbell quick responses of a station's devices (:class:`StationQuickResponse`)."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Final, Protocol

from .._logging import LogThrottle, redact_serial
from ..devices.conditions import ConditionUnit, Groups, passes
from ..devices.quick_response import (
    LIST_ACTION,
    PLAY_ACTION,
    PLAY_COMMAND,
    VOICE_IDS,
    QuickResponse,
    list_recipe,
    parse_quick_responses,
    quick_response_actions,
)
from ..devices.support import Evidence, Support
from ..exceptions import ProtocolError, QuickResponseUnsupportedError
from .base import _NOT_PAIRED

if TYPE_CHECKING:
    from ..devices.model_settings import WriteContext
    from ..p2p.session import StationSession

_LOGGER = logging.getLogger(__name__)

_DECLARED: Final = (
    "the {code} thing description declares {action} and the library sends it as its "
    "handler does (declared, eufy app; not verified on hardware)"
)


class QuickResponseOwner(Protocol):
    """The station members a :class:`StationQuickResponse` uses."""

    session: StationSession
    _log_name: str

    def _is_paired(self, device_sn: str) -> bool: ...

    def _product_code(self, serial: str) -> str | None: ...

    def _condition_unit(self, serial: str) -> ConditionUnit: ...

    def _over_webrtc(self, device_sn: str, sends: str) -> str | None: ...

    def _where(self, device_sn: str) -> str: ...

    def _write_context(self, device_sn: str | None, channel: int | None) -> WriteContext: ...

    def _command_target(self, device_sn: str, channel: int) -> int: ...


def _voice_id(value: object) -> int:
    """``value`` as a voice id: a 32-bit int, else ``ValueError``."""
    if isinstance(value, bool) or not isinstance(value, int) or value not in VOICE_IDS:
        raise ValueError(f"voice_id must be a 32-bit int, got {value!r}")
    return value


def _gate_text(groups: Groups) -> str:
    """``groups`` as a reason names them: each group's conditions joined by "and"."""
    return "; or ".join(
        " and ".join(f"{c.kind} {c.qualifier} {c.value}" for c in group) for group in groups
    )


class StationQuickResponse:
    """The quick responses of a station's doorbells: which device the library sends them
    to (as the eufy app decides it, from the generated table), the list query and its
    last answer per device, and the play.
    """

    def __init__(self, station: QuickResponseOwner) -> None:
        self._station = station
        self.lists: dict[str, tuple[QuickResponse, ...]] = {}
        self._throttle = LogThrottle()

    def _refusal(self, device_sn: str, action: str) -> str | None:
        """Why the library does not send ``action`` (:data:`PLAY_ACTION` or
        :data:`LIST_ACTION`) to ``device_sn``, or None when it does."""
        if not self._station._is_paired(device_sn):
            return _NOT_PAIRED
        code = self._station._product_code(device_sn)
        actions = quick_response_actions(code)
        play = None if actions is None else actions.play
        name = code or "this model"
        if play is None:
            return f"the {name} thing description declares no {PLAY_ACTION}"
        if play.form is None:
            return f"the {name} handler sends no {PLAY_ACTION} (the eufy app sends nothing)"
        listing = None if actions is None else actions.list
        if action == LIST_ACTION and (listing is None or listing.form is None):
            return f"the {name} thing description declares no {LIST_ACTION} (no device-held list)"
        gates = [(PLAY_ACTION, play.available)]
        if action == LIST_ACTION and listing is not None:
            gates.append((LIST_ACTION, listing.available))
        unit = self._station._condition_unit(device_sn)
        for gated, gate in gates:
            verdict = passes(gate, unit)
            if verdict is not True:
                return (
                    f"the eufy app offers {gated} on a {name} only where {_gate_text(gate)} "
                    f"({'cannot tell' if verdict is None else 'not met'}: firmware "
                    f"{unit.firmware or 'unknown'} {self._station._where(device_sn)}, station "
                    f"firmware {unit.parent_firmware or 'unknown'})"
                )
        return self._station._over_webrtc(device_sn, "sends quick responses to")

    def support(self, device_sn: str, action: str = PLAY_ACTION) -> Evidence:
        """See :meth:`Station.quick_response_support`."""
        reason = self._refusal(device_sn, action)
        if reason is not None:
            return Evidence(Support.UNKNOWN, reason)
        code = self._station._product_code(device_sn)
        return Evidence(Support.DECLARED, _DECLARED.format(code=code, action=action))

    def _require(self, device_sn: str, action: str) -> None:
        reason = self._refusal(device_sn, action)
        if reason is not None:
            raise QuickResponseUnsupportedError(
                f"{redact_serial(device_sn)}: {reason}", reason=reason, device_sn=device_sn
            )

    def cached(self, device_sn: str) -> tuple[QuickResponse, ...] | None:
        """See :meth:`Station.quick_responses`."""
        return self.lists.get(device_sn)

    async def async_list(self, device_sn: str) -> tuple[QuickResponse, ...]:
        """See :meth:`Station.async_quick_responses`."""
        self._require(device_sn, LIST_ACTION)
        actions = quick_response_actions(self._station._product_code(device_sn))
        id_text = actions is not None and actions.list is not None and actions.list.id_text
        ctx = self._station._write_context(device_sn, None)
        target = self._station._command_target(ctx.device_sn, ctx.channel)
        reply = await self._station.session.async_run_recipe(list_recipe(), channel=target)
        try:
            responses = parse_quick_responses(reply.payload or {}, id_text=id_text)
        except ProtocolError as err:
            if self._throttle.should_log(("malformed", device_sn)):
                _LOGGER.warning(
                    "%s: %s sent a quick-response list the eufy app shows as empty: %s",
                    self._station._log_name,
                    redact_serial(device_sn),
                    err,
                )
            responses = ()
        self.lists[device_sn] = responses
        return responses

    async def async_play(self, device_sn: str, voice_id: int) -> None:
        """See :meth:`Station.async_play_quick_response`."""
        value = _voice_id(voice_id)
        self._require(device_sn, PLAY_ACTION)
        ctx = self._station._write_context(device_sn, None)
        await self._station.session.async_send_ecb_scalar(PLAY_COMMAND, value, channel=ctx.channel)
