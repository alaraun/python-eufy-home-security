"""A station's key override: another cipher's ECC key for a station whose named cipher's key
does not open its CONN_INIT reply.

The eufy app offers no such choice: it looks a key up only under the cipher id the station
names. An override exists only after :meth:`~..client.EufySecurity.async_enable_key_override`
stored one for the station, and the session tries it only after the named key failed the
reply's tag check.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True, slots=True, kw_only=True)
class KeyOverride:
    """Which cipher's key a station's handshake uses instead of the named one's; cipher ids
    only, no key. ``used_cipher_id`` equals ``named_cipher_id`` when the key is an earlier
    copy of the named cipher's."""

    named_cipher_id: int
    """The cipher the station names; a station naming another one ends the override."""
    used_cipher_id: int
    """The cipher whose key opens the station's reply."""


@dataclass(frozen=True, slots=True, kw_only=True)
class StoredKeyOverride:
    """A :class:`KeyOverride` with its key and the station owner whose key it is."""

    override: KeyOverride
    account_id: str = field(repr=False)
    ecc_private_key: str = field(repr=False)


class KeyOverrideStore(Protocol):
    """Where one station's override is kept."""

    def current(self) -> StoredKeyOverride | None:
        """The stored override; None without one."""
        ...

    async def async_drop(self, stored: StoredKeyOverride, reason: str) -> None:
        """Forget ``stored``, unless another override replaced it meanwhile."""
        ...
