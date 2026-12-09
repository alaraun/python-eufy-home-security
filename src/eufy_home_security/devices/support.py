"""Verification status: how much is known about a device model, a capability or an event.

:class:`Support` / :class:`Evidence` grade a model, a profile's capability or an event
field. Settings carry no grade: they come from the generated per-model files.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Support(StrEnum):
    """How a model, capability or event is known to work.

    Only ``VERIFIED`` controls should be exposed to end users by default; a ``REPORTED``
    read-only value may be shown as a diagnostic.
    """

    VERIFIED = "verified"
    """Proven on real hardware: a live capture, or a live write plus read-back."""
    DECLARED = "declared"
    """Present in the app's own code or enums, not yet proven on hardware."""
    REPORTED = "reported"
    """Reported by a user from their own hardware, not reproduced here, with nothing in
    the app's code that declares it (see docs/reference/hardware-verification.md
    § Reported by users)."""
    UNKNOWN = "unknown"
    """Seen but not understood, or known not to work."""


@dataclass(frozen=True, slots=True)
class Evidence:
    """A support status with its provenance.

    ``source`` says how the status was established (never a real identifier);
    ``note`` carries caveats a consumer should know about.
    """

    support: Support
    source: str
    note: str = ""
