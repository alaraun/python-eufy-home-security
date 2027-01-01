"""The contract between a station session and its parts: inbound frames and requests."""

from __future__ import annotations

import logging
import struct
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Protocol

from ...exceptions import (
    AccountRejectedError,
    CameraWakeError,
    CommandRejectedError,
    CommandUnsupportedError,
    ProtocolError,
)
from ..messages import (
    CAMERA_WAKE_CODES,
    CMD_DOWNLOAD_VIDEO,
    CMD_RECORD_VIEW,
    RECEIPT_CODES,
    RECEIPT_NOT_HANDLED,
    RESULT_INVALID_ACCOUNT,
    RESULT_INVALID_COMMAND,
)
from ..xzyh import Frame, FrameType

if TYPE_CHECKING:
    from . import CommandIdentity
    from .recorder import SessionRecorder

_LOGGER = logging.getLogger(__name__)

FRAME_READ_ERRORS: Final = (
    ProtocolError,
    ValueError,
    LookupError,
    TypeError,
    AttributeError,
    ArithmeticError,
    struct.error,
)
"""What reading a frame of another shape than expected raises. It costs that frame only."""

_RECORDING_COMMANDS = frozenset({CMD_DOWNLOAD_VIDEO, CMD_RECORD_VIEW})


class FrameDecoder(Protocol):
    """The session's decoders an :class:`Inbound` uses."""

    def _decode_json(self, frame: Frame) -> dict[str, Any] | None: ...

    def _decode_receipt(self, channel: int, frame: Frame) -> tuple[int, int | None] | None: ...

    def _decode_alarm_mode(self, frame: Frame) -> int | None: ...


@dataclass(slots=True)
class Inbound:
    """One reassembled frame, with its JSON body decrypted at most once."""

    channel: int
    frame: Frame
    _session: FrameDecoder = field(repr=False)
    _json: dict[str, Any] | None = field(default=None, repr=False)
    _json_done: bool = field(default=False, repr=False)
    _mode: int | None = field(default=None, repr=False)
    _mode_done: bool = field(default=False, repr=False)
    _receipt: int | None = field(default=None, repr=False)
    _receipt_done: bool = field(default=False, repr=False)
    _result_slot: int | None = field(default=None, repr=False)

    @property
    def type(self) -> int:
        return self.frame.type

    def json(self) -> dict[str, Any] | None:
        """The frame's JSON body, decoded at most once; None for a command receipt."""
        if not self._json_done:
            receipt = self.receipt() is not None
            self._json = None if receipt else self._session._decode_json(self.frame)
            self._json_done = True
        return self._json

    def receipt(self) -> int | None:
        """The code of a command receipt on the request channel (0), decoded at most once;
        None for any other frame.

        On an RSA session it is the reply to a send of the frame's type, its code read
        in clear as the eufy app reads it (:meth:`StationSession._decode_receipt`).
        """
        if not self._receipt_done:
            decoded = self._session._decode_receipt(self.channel, self.frame)
            if decoded is not None:
                self._receipt, self._result_slot = decoded
            self._receipt_done = True
        return self._receipt

    def result_slot(self) -> int | None:
        """On an RSA session, the slot of the send whose result this frame is
        (:meth:`~.link.P2PLink._send_request`); None on a GCM session or for no result."""
        self.receipt()
        return self._result_slot

    def alarm_mode(self) -> int | None:
        """The guard mode of a 0x047F report, decoded at most once; None for a command
        receipt."""
        if not self._mode_done:
            receipt = self.receipt() is not None
            self._mode = None if receipt else self._session._decode_alarm_mode(self.frame)
            self._mode_done = True
        return self._mode


type Matcher = Callable[[Inbound], object | None]


class RequestCore(Protocol):
    """The session members a request-only part (history, stills, queries) uses."""

    serial: str
    _log_name: str
    _recorder: SessionRecorder

    async def async_connect(self) -> None: ...

    def _require_creds(self) -> CommandIdentity: ...

    def _station_msg(
        self,
        account_id: str,
        command: int,
        payload: Mapping[str, Any] | Sequence[Any],
        *,
        transaction: str | None = None,
    ) -> bytes: ...

    def _send_secure(
        self,
        plaintext: bytes,
        *,
        frame_type: int = FrameType.CMD_TRANSFER,
        dev_type: int | None = None,
        flag: int = 0,
    ) -> int: ...

    async def _request(
        self,
        send: Callable[[], object],
        match: Matcher,
        *,
        timeout: float,
        resend_after: float | None = None,
        label: str = "request",
        send_only_under_lock: bool = False,
    ) -> object: ...


def _rejection(
    command: int, code: int, message: str = "", *, from_result: bool = False
) -> CommandRejectedError:
    """The error a non-zero result or receipt code raises on every command path: -104
    :class:`AccountRejectedError`, -103 :class:`CommandUnsupportedError`, any other
    :class:`CommandRejectedError`. ``from_result``: the code is the command's channel-0
    result, not a code in a reply's body."""
    if code == RESULT_INVALID_ACCOUNT:
        return AccountRejectedError(command, code, message, from_result=from_result)
    if code == RESULT_INVALID_COMMAND:
        return CommandUnsupportedError(command, code, message, from_result=from_result)
    return CommandRejectedError(command, code, message, from_result=from_result)


def _receipt_error(command: int, code: int, *, from_result: bool = True) -> CommandRejectedError:
    """The error a non-zero command receipt or result raises: -108
    :class:`CommandUnsupportedError`, a camera wake failure :class:`CameraWakeError`,
    any other code as :func:`_rejection` maps it."""
    name = RECEIPT_CODES.get(code, "")
    if code == RECEIPT_NOT_HANDLED:
        return CommandUnsupportedError(command, code, name, from_result=from_result)
    if code in CAMERA_WAKE_CODES:
        return CameraWakeError(
            command,
            code,
            f"the station could not wake the camera ({name})",
            from_result=from_result,
        )
    return _rejection(command, code, f"command receipt {name}".rstrip(), from_result=from_result)


RESULT_RESEND_CODES: Final = range(1, 21)
"""Result codes on which a command is sent once more at once: the eufy app resends a
request whose channel-0 result is 1 to 20 (busy), once (declared, eufy app). A P2P rule: a
WebRTC link reports a positive result as 0."""
RESULT_RESEND_WINDOW: Final = 10.0
"""Seconds from a command's start within which that resend is still sent (the app's)."""


async def resend_busy[R](
    attempt: Callable[[], Awaitable[R]], *, started: float, log_name: str
) -> R:
    """Run ``attempt``, and once more at once when it fails with a channel-0 result code in
    :data:`RESULT_RESEND_CODES` within :data:`RESULT_RESEND_WINDOW` of ``started`` (the
    request's start), as the eufy app resends such a request; the second answer is final.

    The caller holds its command lock across both runs, so a command queued behind this
    one is sent after the resend, as the app keeps a request queued until its final answer.
    A 1700 recipe's caller holds the recipe lock: it orders the resend against other
    recipes only, as a recipe holds the command lock for its send alone.
    """
    try:
        return await attempt()
    except CommandRejectedError as err:
        if (
            not err.from_result
            or err.code not in RESULT_RESEND_CODES
            or time.monotonic() - started >= RESULT_RESEND_WINDOW
        ):
            raise
        _LOGGER.debug(
            "%s: command %d answered %d (busy); sending it once more",
            log_name,
            err.command,
            err.code,
        )
    return await attempt()
