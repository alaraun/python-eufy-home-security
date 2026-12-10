"""``exceptions.py``: the serials an error names, on every error class."""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

import pytest

import eufy_home_security
from eufy_home_security import exceptions as exceptions_module
from eufy_home_security.exceptions import (
    AccountRejectedError,
    CallRefusedError,
    ChimeLimitError,
    CipherUnavailableError,
    CloudApiError,
    CommandNotAppliedError,
    CommandRejectedError,
    CommunicationError,
    DeviceBusyError,
    DeviceTimeoutError,
    EmptyResponseError,
    EufySecurityError,
    PtzActionUnsupportedError,
    QuickResponseUnsupportedError,
    RateLimitedError,
    RecordNotFoundError,
    RefreshCooldownError,
    SignalingError,
    UnsupportedError,
    ZoomRefusal,
)
from eufy_home_security.testing import SYNTHETIC

SN = SYNTHETIC.camera_sn
SRC = Path(__file__).resolve().parent.parent / "src" / "eufy_home_security"
#: What a message names a device with: a redacted serial, or a station's log name.
NAMING = ("redact_serial(", "self._log_name")


class _InUseError(UnsupportedError):
    """A subclass with an initialiser of its own that names no device."""

    def __init__(self) -> None:
        super().__init__("in use")


def test_an_error_names_no_device_by_default() -> None:
    assert EufySecurityError("x").device_sn is None
    assert CloudApiError(1, "x").device_sn is None
    assert _InUseError().device_sn is None


@pytest.mark.parametrize(
    "err",
    [
        UnsupportedError("m", device_sn=SN),
        PtzActionUnsupportedError("m", action="set_preset_positions", device_sn=SN),
        QuickResponseUnsupportedError("m", reason="r", device_sn=SN),
        ChimeLimitError("m", limit=7, device_sn=SN),
        RecordNotFoundError("m", device_sn=SN),
        DeviceBusyError("m", device_sn=SN),
        DeviceTimeoutError("m", device_sn=SN),
        CloudApiError(0, "m", device_sn=SN),
        EmptyResponseError(0, "m", device_sn=SN),
        CipherUnavailableError(
            "m", cipher_id=1, owner_source="own user id", retry_after=1.0, device_sn=SN
        ),
        RateLimitedError("m", device_sn=SN),
        RefreshCooldownError("m", retry_after=1.0, device_sn=SN),
        CommandNotAppliedError(1, "m", device_sn=SN),
    ],
    ids=lambda e: type(e).__name__,
)
def test_an_error_carries_the_serial_it_names(err: EufySecurityError) -> None:
    assert err.device_sn == SN


def test_an_account_refusal_is_a_rejection_with_its_code() -> None:
    """-104 keeps the :class:`CommandRejectedError` contract and is public."""
    err = AccountRejectedError(1224, -104, "INVALID_ACCOUNT")
    assert isinstance(err, CommandRejectedError)
    assert not isinstance(err, UnsupportedError)
    assert (err.command, err.code) == (1224, -104)
    assert str(err) == "command 1224 rejected with code -104: INVALID_ACCOUNT"
    assert eufy_home_security.AccountRejectedError is AccountRejectedError
    assert "AccountRejectedError" in eufy_home_security.__all__


def test_every_public_error_is_exported_at_the_package_root() -> None:
    """A consumer catches every library error from ``eufy_home_security`` itself (the lock
    refusals included), never from the module that defines it."""
    defined = {
        name
        for name, obj in vars(exceptions_module).items()
        if inspect.isclass(obj)
        and issubclass(obj, BaseException)
        and obj.__module__ == exceptions_module.__name__
        and not name.startswith("_")
    }
    assert {"GuestAccessError", "MqttAccountRequiredError", "LockNotMovedError"} <= defined
    assert defined - set(eufy_home_security.__all__) == set()
    for name in defined:
        assert getattr(eufy_home_security, name) is getattr(exceptions_module, name)


def test_an_error_lists_every_device_it_names() -> None:
    other = SYNTHETIC.station_sn
    assert EufySecurityError("x").device_sns == ()
    assert UnsupportedError("m", device_sn=SN).device_sns == (SN,)
    listed = CommandNotAppliedError(1, "m", device_sns=[SN, other, SN])
    assert (listed.device_sn, listed.device_sns) == (SN, (SN, other))
    first = UnsupportedError("m", device_sn=other, device_sns=(SN, other))
    assert (first.device_sn, first.device_sns) == (other, (other, SN))


def _unnamed_sites() -> list[str]:
    """Library errors built with a message naming a device but no ``device_sn``."""
    out = []
    for path in sorted(SRC.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(text)):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
                continue
            if not node.func.id.endswith("Error") or node.func.id == "ValueError":
                continue
            source = ast.get_source_segment(text, node) or ""
            named = any(n in source for n in NAMING)
            if named and not any(k.arg == "device_sn" for k in node.keywords):
                out.append(f"{path.relative_to(SRC)}:{node.lineno}")
    return out


def test_every_error_naming_a_device_carries_its_serial() -> None:
    assert _unnamed_sites() == []


def test_a_signaling_refusal_is_a_communication_error_with_its_code() -> None:
    err = CallRefusedError("busy", code=486, device_sn=SN)
    assert isinstance(err, SignalingError)
    assert isinstance(err, CommunicationError)
    assert (err.code, err.device_sn) == (486, SN)
    assert SignalingError("gone").code is None
    assert eufy_home_security.CallRefusedError is CallRefusedError
    assert eufy_home_security.SignalingError is SignalingError


def test_each_zoom_refusal_keeps_its_public_value() -> None:
    assert {m.name: m.value for m in ZoomRefusal} == {
        "NO_ZOOM": "no_zoom",
        "DUAL_VIEW": "dual_view",
        "UNREADABLE_VIEW_MODE": "unreadable_view_mode",
        "FIXED_LENS_VIEW": "fixed_lens_view",
    }
