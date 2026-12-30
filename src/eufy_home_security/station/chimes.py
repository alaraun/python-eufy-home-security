"""A doorbell's MiniBase Chimes through its station (:class:`StationChimes`)."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from typing import TYPE_CHECKING, Any, Final, Protocol

from .._logging import redact_serial
from ..devices.chimes import (
    CHIME_TONES,
    VOLUME_MIN,
    ChimeDevice,
    MiniBaseChime,
    association_blocked,
    association_limit,
    chime_devices,
    chime_product,
    chimes_from,
    handler_entry,
    merged_chimes,
    screen_entries,
    stored_chimes,
)
from ..devices.model_settings import CHIME_SETTING, body_with_account, typed_write
from ..exceptions import (
    ChimeLimitError,
    CommandNotAppliedError,
    CurrentValueUnknownError,
    UnsupportedError,
)
from ..p2p.session import CommandOutcome

if TYPE_CHECKING:
    from ..devices.model_settings import Setting, WriteContext
    from ..p2p.session import StationSession
    from . import StationState
    from .configuration import ConfigRules

type Change = Callable[[Mapping[str, Any]], dict[str, Any]]
"""The members a change sets on the chime's current entry."""


class ChimesOwner(Protocol):
    """The station members a :class:`StationChimes` uses."""

    session: StationSession

    @property
    def state(self) -> StationState | None: ...

    def settings_for(self, device_sn: str | None = None) -> tuple[Setting, ...]: ...

    def _product_code(self, serial: str) -> str | None: ...

    def _account_devices(self) -> Sequence[ChimeDevice]: ...

    def _write_context(self, device_sn: str | None, channel: int | None) -> WriteContext: ...

    def _command_target(self, device_sn: str, channel: int) -> int: ...

    def _merging(self, setting: Setting, channel: int) -> AbstractAsyncContextManager[None]: ...

    def _config_rules(self) -> ConfigRules: ...


class StationChimes:
    """The MiniBase Chimes of a station's doorbells: their descriptors and per-chime writes.

    A write reads the doorbell's chime list fresh, changes the one chime as the eufy app's
    chime screen does (:func:`~..devices.chimes.merged_chimes`) and writes the whole list
    with the owner's id, holding the doorbell's list lock from the read until the reply.
    """

    def __init__(self, station: ChimesOwner) -> None:
        self._station = station

    def chimes_for(self, doorbell_sn: str) -> tuple[MiniBaseChime, ...]:
        """See :meth:`~.Station.chimes_for`."""
        if self._setting(doorbell_sn) is None:
            return ()
        return self._chimes(doorbell_sn, self._station._account_devices())

    def _chimes(
        self, doorbell_sn: str, devices: Sequence[ChimeDevice]
    ) -> tuple[MiniBaseChime, ...]:
        """The doorbell's chimes among ``devices``, with the state's stored list."""
        state = self._station.state
        value = None if state is None else state.setting(CHIME_SETTING, device_sn=doorbell_sn)
        return chimes_from(doorbell_sn, devices, value)

    def _setting(self, doorbell_sn: str) -> Setting | None:
        """The doorbell's chime list; None for a device without one. Raises
        ``UnsupportedError`` for a device not paired here."""
        return next(
            (s for s in self._station.settings_for(doorbell_sn) if s.key == CHIME_SETTING), None
        )

    async def async_set_tone(self, doorbell_sn: str, chime_sn: str, tone: object) -> MiniBaseChime:
        if isinstance(tone, bool) or not isinstance(tone, int) or tone not in CHIME_TONES:
            raise ValueError(f"chime tone {tone!r} is not one of {sorted(CHIME_TONES)}")
        return await self._async_update(
            doorbell_sn,
            chime_sn,
            lambda entry: {"voice_type": tone, "is_play": entry.get("enable")},
        )

    async def async_set_volume(
        self, doorbell_sn: str, chime_sn: str, volume: object
    ) -> MiniBaseChime:
        product = chime_product(chime_sn)
        top = None if product is None else product.volume_max

        def check() -> None:
            if (
                isinstance(volume, bool)
                or not isinstance(volume, int)
                or top is None
                or not VOLUME_MIN <= volume <= top
            ):
                raise ValueError(f"chime volume {volume!r} is not within {VOLUME_MIN}..{top}")

        return await self._async_update(
            doorbell_sn,
            chime_sn,
            lambda entry: {"volume": volume, "is_play": entry.get("enable")},
            check=check,
        )

    async def async_set_enabled(self, doorbell_sn: str, chime_sn: str, on: object) -> MiniBaseChime:
        if not isinstance(on, bool):
            raise ValueError(f"chime switch {on!r} is not a bool")
        flag = 1 if on else 0
        return await self._async_update(
            doorbell_sn, chime_sn, lambda _: {"enable": flag, "is_play": flag}, enabling=on
        )

    async def _async_update(
        self,
        doorbell_sn: str,
        chime_sn: str,
        change: Change,
        *,
        check: Callable[[], None] | None = None,
        enabling: bool = False,
    ) -> MiniBaseChime:
        """Change one chime's entry in the doorbell's list (see the class); returns its
        descriptor after the write, from the account's chimes as listed before it."""
        setting = self._setting(doorbell_sn)
        if setting is None:
            raise UnsupportedError(
                f"{redact_serial(doorbell_sn)} has no MiniBase Chime list", device_sn=doorbell_sn
            )
        listed = chime_devices(doorbell_sn, self._station._account_devices())
        if not any(d.device_sn == chime_sn for d in listed):
            raise UnsupportedError(
                f"{redact_serial(chime_sn)} is not a chime {redact_serial(doorbell_sn)} lists",
                device_sn=chime_sn,
            )
        if check is not None:
            check()
        product = chime_product(chime_sn)
        if product is None or product.repeater:
            raise UnsupportedError(
                f"{redact_serial(chime_sn)} is written through its repeater, which the library "
                "does not do",
                device_sn=chime_sn,
            )
        station = self._station
        ctx = station._write_context(doorbell_sn, None)
        async with station._merging(setting, ctx.channel):
            # The fresh read connects the session, so the owner's id is known below.
            stored = await self._fresh_list(setting, ctx.channel)
            entries = screen_entries(stored, listed)
            entry = next(e for e in entries if e.get("chime_sn") == chime_sn)
            limit = association_limit(station._product_code(doorbell_sn))
            if enabling and association_blocked(entries, chime_sn, limit):
                raise ChimeLimitError(
                    f"{redact_serial(doorbell_sn)} takes at most {limit} chimes switched on",
                    limit=limit or 0,
                    device_sn=chime_sn,
                )
            merged = merged_chimes(stored, entries, chime_sn, change(entry))
            wire = typed_write(setting, {"chimes": merged}, ctx)
            body = body_with_account(wire, station.session.account_id)
            target = station._command_target(ctx.device_sn, ctx.channel)
            outcome = await station.session.async_send_command(
                wire.cmd, channel=target, payload=body
            )
            if outcome is CommandOutcome.APPLIED:
                station.session.apply_local_params(ctx.channel, dict(wire.updates))
            else:
                written = next(e for e in merged if e.get("chime_sn") == chime_sn)
                await self._confirm(setting, ctx.channel, chime_sn, written)
        return next(c for c in self._chimes(doorbell_sn, listed) if c.chime_sn == chime_sn)

    async def _fresh_list(self, setting: Setting, channel: int) -> list[dict[str, Any]]:
        """The doorbell's stored entries from a fresh read; CurrentValueUnknownError when
        the read lacks the doorbell, since the merge would drop what it holds."""
        dump = await self._station.session.async_get_params(expect_channels=(channel,))
        block = dump.devices.get(channel)
        param = setting.read_param or 0
        if block is None:
            raise CurrentValueUnknownError(
                param,
                f"the doorbell on channel {channel} does not report its chime list; "
                "refusing to write it blind",
            )
        return stored_chimes(setting.decode(block.get(param)))

    async def _confirm(
        self, setting: Setting, channel: int, chime_sn: str, written: Mapping[str, Any]
    ) -> None:
        """Confirm a write the doorbell only took (no result) by reading the list back
        until it holds the written chime's switch, volume and tone (:func:`_holds`);
        CommandNotAppliedError when it never does."""
        rules = self._station._config_rules()
        for attempt in range(rules.readback_attempts):
            dump = await self._station.session.async_get_params(expect_channels=(channel,))
            block = dump.devices.get(channel) or {}
            stored = stored_chimes(setting.decode(block.get(setting.read_param or 0)))
            if any(_holds(entry, written) for entry in stored):
                return
            if attempt + 1 < rules.readback_attempts:
                await asyncio.sleep(rules.readback_delay)
        raise CommandNotAppliedError(
            setting.read_param or 0,
            f"the doorbell on channel {channel} took the chime list but does not report the change",
            device_sn=chime_sn,
        )


_CONFIRMED: Final = ("chime_sn", "enable", "volume", "voice_type")
"""The members a read-back must show as written; ``is_play`` is a one-shot the doorbell
clears once it played, and the MAC and trigger type are not what a change sets."""


def _holds(entry: Mapping[str, Any], written: Mapping[str, Any]) -> bool:
    """Whether a stored entry, in the handler's form, holds the written chime's members."""
    stored = handler_entry(entry)
    return all(stored.get(k) == written.get(k) for k in _CONFIRMED)
