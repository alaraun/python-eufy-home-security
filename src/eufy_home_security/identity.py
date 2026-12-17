"""Stable identifiers, and which account serves a station or lock when several can.

A consumer that keeps a registry (Home Assistant's device and entity registries)
needs two guarantees, and both are decided here rather than in each consumer:

* **A stable id per device and entity.** A device is identified by its serial alone:
  a camera keeps its serial when it is moved to another HomeBase (its station and
  channel change), so ids built from (station, channel) would break. An entity is one
  ``(serial, key)`` pair, where ``key`` names what the entity shows — a setting key
  or a fixed name such as ``"guard_mode"``.
* **One account per station.** A HomeBase shared from its owner to another account
  is in both accounts' device lists. Serving it from both would open two P2P
  sessions to one base (which limits them, media first), deliver each event twice,
  and register every id twice. :class:`StationClaims` gives each station to exactly
  one account in the process: the owner's account when it is present, otherwise the
  first to claim it. An MQTT lock is given out the same way, so only one account sends
  it commands: with its station, to the account that holds the station and lists the
  lock, else by itself.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field
from typing import Final

from ._logging import redact, redact_serial
from .cloud.models import CloudDevice

_LOGGER = logging.getLogger(__name__)

_SERIAL: Final = re.compile(r"[A-Za-z0-9]+")
_KEY: Final = re.compile(r"[a-z0-9_]+")


def is_device_serial(serial: str) -> bool:
    """Whether ``serial`` can name a device in an id (letters and digits, not empty)."""
    return _SERIAL.fullmatch(serial) is not None


def entity_unique_id(serial: str, key: str) -> str:
    """The unique id of the entity showing ``key`` on the device ``serial``.

    ``serial_key``: a serial never contains ``_``, so the first ``_`` separates the
    two and different pairs can never produce the same id.
    """
    if not _SERIAL.fullmatch(serial):
        raise ValueError(f"not a device serial: {redact(serial)!r}")
    if not _KEY.fullmatch(key):
        raise ValueError(f"entity key {key!r} must be lower-case letters, digits and _")
    return f"{serial}_{key}"


@dataclass(slots=True)
class _Claim:
    holder: str
    owner: bool
    waiting: dict[str, None] = field(default_factory=dict)  # insertion-ordered set
    # A lock's claim held with the claim of the station it is paired to (None: by itself).
    station: str | None = None
    # A lock's claim (False: a station's); a station's claim beats a lock's of its serial
    # unless the station's account is a guest of the device and the lock's is not.
    lock: bool = False
    # The holder's account is a guest of the device (no lock control).
    guest: bool = False


class StationClaims:
    """Which account serves each station, and each MQTT lock, shared by every account in one
    process.

    Accounts are named by any stable string — :class:`~.client.EufySecurity` uses its
    normalised e-mail. ``on_change(account)`` is called when an account should
    rebuild: it lost a station or lock to another account, or one it was waiting for
    was released. The account keeps its sessions until it rebuilds; in Home Assistant,
    reload that account's config entry.
    """

    def __init__(self, on_change: Callable[[str], None] | None = None) -> None:
        self._on_change = on_change
        self._claims: dict[str, _Claim] = {}
        # Per account, the locks its last claim named (held or waited for).
        self._locks: dict[str, frozenset[str]] = {}

    def holder(self, serial: str) -> str | None:
        """The account serving ``serial``, if any."""
        claim = self._claims.get(serial)
        return claim.holder if claim else None

    def claim(
        self,
        account: str,
        stations: Iterable[CloudDevice],
        locks: Iterable[CloudDevice] = (),
    ) -> frozenset[str]:
        """Claim ``stations`` and ``locks`` (as ``account`` sees them); returns the serials
        it serves.

        A free station, or one this account already serves, is won. A station another
        account serves is won only by its owner's account from a shared member's;
        otherwise this account waits for it.

        ``locks`` are the MQTT locks the account serves without a station of its own, all of
        them on every call: those that are no station, and those that are a station the
        account does not build (its client skips it). A lock paired to a station of
        ``stations`` that the account wins is held with that station: it is taken from an
        account holding it by itself, even its owner's, and given up when the station moves
        to another account that does not list it. Any other lock (its station another
        account holds, nobody holds, or none of ``stations``) is claimed by itself, by the
        rule for stations, but never taken from an account holding it with its station. A
        station's claim beats a lock's claim of the same serial unless the station's account
        is a guest of the device and the lock's account is not (the account that may lock it
        serves it): an account that builds a lock's own station takes it from an account
        holding it as a lock, even its owner's, and a lock's claim takes a station's only from
        such a guest; a serial the account held as a station and claims as a lock now tells
        the accounts waiting for it. A lock the previous call named
        and this one does not is given up as :meth:`release` gives up a station (its waiting
        accounts rebuild).
        """
        stations, locks = list(stations), list(locks)
        listed = frozenset(device.device_sn for device in locks)
        changed: dict[str, None] = {}
        # First: a lock that became a station is given up as a lock, then claimed as one.
        self._give_up(account, self._locks.get(account, frozenset()) - listed, changed)
        won = {d.device_sn for d in stations if self._take(account, d, None, changed, lock=False)}
        served = set(won)
        for device in locks:
            station = device.station_sn
            held_with = station if station in won else None
            if self._take(account, device, held_with, changed, lock=True):
                served.add(device.device_sn)
        self._locks[account] = listed
        self._drop_orphans(changed)
        for other in changed:
            self._notify(other)
        return frozenset(served)

    def _take(
        self,
        account: str,
        device: CloudDevice,
        station: str | None,
        changed: dict[str, None],
        *,
        lock: bool,
    ) -> bool:
        """Claim ``device`` for ``account``, a lock (``lock``) with ``station`` (None: by
        itself); whether the account holds it. An account that loses it goes into
        ``changed``; so do the accounts waiting for it when its holder claims a station's
        serial as a lock from then on."""
        from .lock_commands.control import is_guest  # noqa: PLC0415 - keeps this module light

        serial, owner = device.device_sn, device.account_is_owner
        guest = is_guest(device)
        claim = self._claims.get(serial)
        if claim is None:
            self._claims[serial] = _Claim(account, owner, station=station, lock=lock, guest=guest)
            return True
        if claim.holder == account:
            if lock and not claim.lock:
                changed.update(claim.waiting)
            claim.owner, claim.station, claim.lock, claim.guest = owner, station, lock, guest
            return True
        if lock != claim.lock:
            # A lock that is its own station: the account building the station serves it,
            # unless it is a guest of the lock and the lock's account is not.
            station_guest, lock_guest = (claim.guest, guest) if lock else (guest, claim.guest)
            if (lock_guest or not station_guest) == lock:
                _LOGGER.info("%s is served by another account", redact_serial(serial))
                claim.waiting[account] = None
                return False
            _LOGGER.info(
                "%s goes to the account that %s; the other account stops serving it",
                redact_serial(serial),
                "may lock it" if lock else "builds its station",
            )
        elif station is not None and claim.station in (None, station):
            # Held by itself, or with this station by the account that just lost it.
            _LOGGER.info(
                "%s follows its station's account; the other account stops serving it",
                redact_serial(serial),
            )
        elif owner and not claim.owner and claim.station is None:
            _LOGGER.info(
                "%s moves to its owner's account; the shared account stops serving it",
                redact_serial(serial),
            )
        else:
            _LOGGER.info("%s is served by another account", redact_serial(serial))
            claim.waiting[account] = None
            return False
        changed[claim.holder] = None
        claim.waiting.pop(account, None)
        claim.waiting[claim.holder] = None
        claim.holder, claim.owner, claim.station, claim.lock = account, owner, station, lock
        claim.guest = guest
        return True

    def _drop_orphans(self, changed: dict[str, None]) -> None:
        """Delete the lock claims held with a station their holder no longer holds; their
        waiting accounts go into ``changed``."""
        for serial, claim in list(self._claims.items()):
            if claim.station is not None and self.holder(claim.station) != claim.holder:
                del self._claims[serial]
                changed.update(claim.waiting)

    def release(self, account: str) -> None:
        """Give up every station and lock ``account`` serves; the accounts waiting for them
        rebuild."""
        self._locks.pop(account, None)
        changed: dict[str, None] = {}
        self._give_up(account, None, changed)
        for other in changed:
            self._notify(other)

    def _give_up(
        self, account: str, serials: Collection[str] | None, changed: dict[str, None]
    ) -> None:
        """Give up ``serials`` (None: every one) for ``account``: a claim it holds is
        deleted and its waiting accounts go into ``changed``, a wait of its own is dropped."""
        for serial, claim in list(self._claims.items()):
            if serials is not None and serial not in serials:
                continue
            claim.waiting.pop(account, None)
            if claim.holder == account:
                changed.update(claim.waiting)
                del self._claims[serial]

    def _notify(self, account: str) -> None:
        if self._on_change is None:
            return
        try:
            self._on_change(account)
        except Exception:
            _LOGGER.exception("station claim change callback raised")
