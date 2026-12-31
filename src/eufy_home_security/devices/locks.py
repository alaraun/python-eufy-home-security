"""The lock state of a smart lock, as the eufy app reads it (declared, eufy app).

The state parameter per context comes from the model's file (``lock``, generated from its
handler's read of ``smart_lock_onoff_status``); its codes are read as the app's lock
controls read that property, a push's ``event_type`` as the app sets the lock from it.
See docs/how-to/home-assistant.md § Locks and docs/protocol/events.md § Lock pushes.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from ..p2p._json import json_int
from .model_settings import lock_state_read
from .support import Evidence, Support


class LockState(StrEnum):
    """The state of a lock: the lock-state codes as the eufy app's lock controls name them,
    plus the push-only :attr:`JAMMED` and :attr:`UNKNOWN`."""

    INITIAL = "initial"
    """Code 0: the lock reported no state yet."""
    UNCALIBRATED = "uncalibrated"
    CALIBRATING = "calibrating"
    UNLOCKED = "unlocked"
    LOCKED = "locked"
    INTERMEDIATE = "intermediate"
    """Code 5: the bolt stopped between its positions; the app shows it as jammed."""
    UNLOCKING = "unlocking"
    LOCKING = "locking"
    PASSAGE_MODE = "passage_mode"
    """Code 8: held unlocked (passage mode)."""
    PRIVACY_MODE = "privacy_mode"
    """Code 9: locked against every key but the owner's (privacy mode)."""
    JAMMED = "jammed"
    """A mechanical fault the lock's push reports (no lock-state code); it lasts until the
    next report of the lock's state (a parameter report taken after the push, or a push)."""
    UNKNOWN = "unknown"
    """Nothing reported, a value that is no code or a code the app names no state for, or a
    lock the eufy cloud reports offline."""


class LockMethod(StrEnum):
    """How a lock's push says it was operated, as the eufy app names the method.

    Unlock and lock of the same method share one value: ``automatic`` is both an
    automatic unlock and an automatic lock. ``keypad`` is the lock from the keypad
    (no matching unlock code). ``jammed`` and ``offline`` are the push-only fault
    and offline reports.
    """

    MANUAL = "manual"
    """By hand (the thumbturn)."""
    AUTOMATIC = "automatic"
    """Automatically: an automatic unlock or an automatic lock."""
    PASSCODE = "passcode"
    """By passcode."""
    FINGERPRINT = "fingerprint"
    KEYPAD = "keypad"
    """Locked from the keypad."""
    APP = "app"
    TEMPORARY_PASSCODE = "temporary_passcode"
    NFC = "nfc"
    PALM = "palm"
    ONE_KEY = "one_key"
    """One key (the app's one-tap)."""
    FACE = "face"
    MATTER = "matter"
    JAMMED = "jammed"
    """A mechanical fault the lock's push reports."""
    OFFLINE = "offline"
    """The cloud reports the lock offline."""


class LockStateSource(StrEnum):
    """What delivered a lock state."""

    P2P = "p2p"
    """A station's parameter dump over P2P."""
    NOTIFY = "notify"
    """A station's parameter notify between dumps."""
    CLOUD = "cloud"
    """The device list's parameters (the cloud's copy)."""
    PUSH = "push"
    """A cloud push about the lock (its ``event_type``)."""
    LOCK = "lock"
    """The lock's own status report (over its station or the MQTT broker)."""
    COMMAND = "command"
    """Locking or unlocking: a lock or unlock of this client the lock took, until the
    lock's next report (no report of the lock itself)."""


CODE_STATES: Final[Mapping[int, LockState]] = MappingProxyType(
    {
        0: LockState.INITIAL,
        1: LockState.UNCALIBRATED,
        2: LockState.CALIBRATING,
        3: LockState.UNLOCKED,
        4: LockState.LOCKED,
        5: LockState.INTERMEDIATE,
        6: LockState.UNLOCKING,
        7: LockState.LOCKING,
        8: LockState.PASSAGE_MODE,
        9: LockState.PRIVACY_MODE,
    }
)
"""The state of each code of the lock-state parameter, as the eufy app's lock controls read
the lock's ``smart_lock_onoff_status`` (declared, eufy app)."""

STATE_CODES: Final[Mapping[LockState, int]] = MappingProxyType(
    {state: code for code, state in CODE_STATES.items()}
)
"""The lock-state parameter's code of each state that has one (:data:`CODE_STATES` turned
round), as the eufy app writes a status it receives into the lock's device record."""


def state_of_code(raw: object) -> LockState:
    """The state of a lock-state parameter's value (its text or number): the code's state,
    :attr:`LockState.UNKNOWN` for None, a value that is no integer, or another integer."""
    code = json_int(raw.strip() if isinstance(raw, str) else raw)
    return LockState.UNKNOWN if code is None else CODE_STATES.get(code, LockState.UNKNOWN)


_UNLOCK_EVENTS: Final = (257, 258, 259, 260, 261, 269, 270, 530, 532, 538, 549, 550, 562)
_LOCK_EVENTS: Final = (262, 263, 264, 265, 266, 267, 268, 271, 531, 533, 551, 552, 561)
_JAMMED_EVENTS: Final = (517, 519)
LOCK_OFFLINE_EVENT: Final = 516
"""The push ``event_type`` of a lock the cloud reports offline."""

PUSH_STATES: Final[Mapping[int, LockState]] = MappingProxyType(
    {
        **dict.fromkeys(_UNLOCK_EVENTS, LockState.UNLOCKED),
        **dict.fromkeys(_LOCK_EVENTS, LockState.LOCKED),
        **dict.fromkeys(_JAMMED_EVENTS, LockState.JAMMED),
        LOCK_OFFLINE_EVENT: LockState.UNKNOWN,
    }
)
"""The state a lock's push ``event_type`` sets, as the eufy app sets its card from the
push (declared, eufy app): each unlock event (by hand, code, fingerprint, app, NFC, palm,
face, one key, Matter, ...) unlocked, each lock event locked, a mechanical fault jammed.
An offline lock (:data:`LOCK_OFFLINE_EVENT`) is :attr:`LockState.UNKNOWN`: the library's
reading; the app sets a code its card shows as its fault state."""

PUSH_USER_EVENTS: Final = frozenset(
    {259, 260, 261, 264, 266, 267, 268, 269, 270, 271, 530, 531, 538}
)
"""Lock push ``event_type`` codes whose ``nick_name`` is the user the eufy app names: a
code, fingerprint, app, temporary code, NFC, palm or face (declared, eufy app). Other
lock-state pushes (by hand, automatic, the keypad, one key, Matter, jammed, offline) name
no user."""

PUSH_METHODS: Final[Mapping[int, LockMethod]] = MappingProxyType(
    {
        257: LockMethod.MANUAL,
        258: LockMethod.AUTOMATIC,
        259: LockMethod.PASSCODE,
        260: LockMethod.FINGERPRINT,
        261: LockMethod.APP,
        262: LockMethod.MANUAL,
        263: LockMethod.KEYPAD,
        264: LockMethod.APP,
        265: LockMethod.AUTOMATIC,
        266: LockMethod.PASSCODE,
        267: LockMethod.FINGERPRINT,
        268: LockMethod.TEMPORARY_PASSCODE,
        269: LockMethod.TEMPORARY_PASSCODE,
        270: LockMethod.NFC,
        271: LockMethod.NFC,
        516: LockMethod.OFFLINE,
        517: LockMethod.JAMMED,
        519: LockMethod.JAMMED,
        530: LockMethod.PALM,
        531: LockMethod.PALM,
        532: LockMethod.ONE_KEY,
        533: LockMethod.ONE_KEY,
        538: LockMethod.FACE,
        549: LockMethod.MATTER,
        550: LockMethod.MATTER,
        551: LockMethod.MATTER,
        552: LockMethod.MATTER,
        561: LockMethod.MATTER,
        562: LockMethod.MATTER,
    }
)
"""The method of each lock-state push ``event_type`` (:data:`PUSH_STATES`), as the eufy
app names it (declared, eufy app). Unlock and lock of one method share the value; 258
and 265 are both :attr:`LockMethod.AUTOMATIC`. The unlock order is the one
``docs/protocol/events.md`` lists: by hand, automatically, by code, fingerprint, app,
temporary code, NFC, palm, one key, face, Matter."""


def method_of_code(raw: object) -> LockMethod | None:
    """The method of a lock push's ``event_type`` (its text or number): the code's
    method, None for None, a value that is no integer, or a code that sets no lock
    state."""
    code = json_int(raw.strip() if isinstance(raw, str) else raw)
    return None if code is None else PUSH_METHODS.get(code)


@dataclass(frozen=True, slots=True, kw_only=True)
class LockReading:
    """A lock's state and where it came from.

    ``raw`` is the lock-state parameter's value for a parameter source (the state code for
    the lock's own report), None for a push; ``event_type`` is the push's for
    :attr:`LockStateSource.PUSH`, else None. ``observed_at`` is the epoch time in seconds
    the report dates from, by which readings are ordered (see
    :class:`~..station.locks.LockStates`): its arrival, the cloud's upload time of its
    copy, or the push's event time; None for a cloud copy without one. It takes no part in
    equality.
    """

    state: LockState
    source: LockStateSource
    raw: str | None = None
    event_type: int | None = None
    observed_at: float | None = field(default=None, compare=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class LockBattery:
    """The battery level of a lock no station of the client serves
    (:meth:`~..client.EufySecurity.lock_battery`), in %.

    ``source`` is :attr:`LockStateSource.LOCK` for the level in the lock's own status report,
    :attr:`LockStateSource.CLOUD` for the device list's copy. ``observed_at`` is the epoch
    time in seconds it dates from: the report's arrival, or the cloud's upload time of the
    copy (None without one). It takes no part in equality.
    """

    level: int
    source: LockStateSource
    observed_at: float | None = field(default=None, compare=False)


_DECLARED: Final = Evidence(
    Support.DECLARED,
    "declared (eufy app): the model's smart_lock_onoff_status read and the lock card's "
    "state codes and push events",
    "state; lock and unlock where the model's command route allows it "
    "(EufySecurity.lock_control); not verified on hardware",
)


def lock_evidence(product_code: str | None) -> Evidence | None:
    """The grade of a model's lock state; None for a model without one (no file, or no
    ``lock`` in it). Reads the model's file like :func:`~.model_settings.settings_of`
    (same memo) and raises like it."""
    return None if lock_state_read(product_code) is None else _DECLARED
