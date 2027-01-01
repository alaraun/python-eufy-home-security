"""A doorbell's MiniBase Chimes through a station (``Station.chimes_for`` and the per-chime
writes) against the fake station: a T8030 with the doorbell on channel 1, the account's
chimes in its device list."""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import json
from collections.abc import AsyncIterator, Callable
from typing import Any

import pytest

import eufy_home_security.p2p.session as session_mod
import eufy_home_security.station as station_mod
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.model_settings import CHIME_SETTING
from eufy_home_security.events import ParamChanged, StationStateChanged
from eufy_home_security.exceptions import (
    ChimeLimitError,
    CommandNotAppliedError,
    CurrentValueUnknownError,
    UnsupportedError,
)
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC, FakeStation
from eufy_home_security.testing.station import request_params

DOORBELL = "T8213P0000000000"
LIMITED = "T8217P0000000000"  # a doorbell whose thing description caps enabled chimes at 7
MINI = "T8023P0000000011"
MINI_2 = "T8023P0000000012"
WIFI = "T8026P0000000013"
PARAM = 6239

STATION = CloudDevice(
    device_sn=SYNTHETIC.station_sn,
    device_type=18,
    name="Home Base",
    p2p_did=SYNTHETIC.did,
    main_sw_version="3.8.7.4",
)


def _chime(serial: str, name: str = "Hall", mac: str = "02000000a001") -> CloudDevice:
    return CloudDevice(
        device_sn=serial, device_type=0, name=name, raw={"device_sn": serial, "wifi_mac": mac}
    )


def _entry(serial: str, **members: Any) -> dict[str, Any]:
    entry = {
        "chime_mac": "02000000a001",
        "chime_sn": serial,
        "enable": 1,
        "volume": 13,
        "voice_type": 3,
        "is_play": 0,
        "trigger_type": 1,
    }
    return {**entry, **members}


def _stored(*entries: dict[str, Any], owner: str = SYNTHETIC.account_id) -> str:
    """6239 as the doorbell stores it: base64 of the handler's params, owner id included."""
    text = json.dumps({"chimes": list(entries), "encrypt_key": owner}, separators=(",", ":"))
    return base64.b64encode(text.encode()).decode()


def _station(
    fake: FakeStation, doorbell: str = DOORBELL, chimes: list[CloudDevice] | None = None
) -> Station:
    fake.params[1] = fake.params.pop(0)
    fake.reply_to_settings = True
    fake.object_params = {PARAM}

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn, credentials, host="127.0.0.1", port=fake.discovery_port
    )
    bell = CloudDevice(
        device_sn=doorbell,
        device_type=5,
        name="Door",
        station_sn=SYNTHETIC.station_sn,
        channel=1,
    )
    listed = [STATION, bell, *(chimes if chimes is not None else [_chime(MINI), _chime(WIFI)])]
    return Station(STATION, session, sub_devices=[bell], account_devices=lambda: listed)


@pytest.fixture
async def fake() -> AsyncIterator[FakeStation]:
    station = FakeStation()
    await station.start()
    yield station
    station.stop()


@pytest.fixture
async def hub(fake: FakeStation) -> AsyncIterator[Station]:
    fake.params.setdefault(0, {})[PARAM] = _stored(_entry(MINI, voice_type=3))
    st = _station(fake)
    await st.async_update()
    yield st
    await st.async_close()


def _sent(fake: FakeStation) -> list[dict[str, Any]]:
    return [obj for obj in fake.received if obj.get("cmd") == PARAM]


# ── reading ──────────────────────────────────────────────────────────────────


async def test_each_chime_the_account_owns_is_listed_with_its_stored_state(hub: Station) -> None:
    hall, wifi = hub.chimes_for(DOORBELL)
    assert (hall.chime_sn, hall.name, hall.enabled, hall.tone, hall.volume) == (
        MINI, "Hall", True, 3, 13,
    )  # fmt: skip
    assert (hall.stored, hall.writable, hall.doorbell_sn) == (True, True, DOORBELL)
    assert (wifi.chime_sn, wifi.stored, wifi.writable) == (WIFI, False, False)


async def test_the_raw_list_reads_without_the_owner_id(hub: Station) -> None:
    state = hub.state
    assert state is not None
    value = state.setting(CHIME_SETTING, device_sn=DOORBELL)
    assert value == {"chimes": [_entry(MINI)]}


async def test_a_device_without_the_chime_list_has_no_chimes(fake: FakeStation) -> None:
    st = _station(fake, doorbell="T8160P0000000000")
    try:
        await st.async_load_settings()
        assert st.chimes_for("T8160P0000000000") == ()
        with pytest.raises(UnsupportedError):
            await st.async_set_chime_tone("T8160P0000000000", MINI, 1)
    finally:
        await st.async_close()
    assert not _sent(fake)


async def test_an_unpaired_doorbell_is_refused(hub: Station) -> None:
    with pytest.raises(UnsupportedError):
        hub.chimes_for("T8213P0000000099")


async def test_without_an_account_list_the_station_s_own_records_are_searched(
    fake: FakeStation,
) -> None:
    st = _station(fake)
    own = Station(STATION, st.session, sub_devices=st.sub_devices)
    try:
        await own.async_load_settings()
        assert own.chimes_for(DOORBELL) == ()
    finally:
        await st.async_close()


# ── writing ──────────────────────────────────────────────────────────────────


async def test_a_tone_write_sends_the_merged_list_with_the_owner_id(
    hub: Station, fake: FakeStation
) -> None:
    """The list is read fresh from the doorbell: a chime the app changed meanwhile and a
    stored chime the doorbell no longer lists are kept; the changed chime plays."""
    gone = _entry("T8023P0000000099", voice_type=5, is_play=1)
    fake.params[1][PARAM] = _stored(_entry(MINI, voice_type=6, enable=0), gone)
    chime = await hub.async_set_chime_tone(DOORBELL, MINI, 8)
    (sent,) = _sent(fake)
    assert sent["mChannel"] == 1
    assert request_params(sent) == {
        "chimes": [
            {**gone, "is_play": 0},
            _entry(MINI, voice_type=8, enable=0, is_play=0),
            _entry(WIFI, chime_mac="02000000a001", enable=0, volume=50, voice_type=0),
        ],
        "encrypt_key": fake.account_id,
    }
    assert (chime.chime_sn, chime.tone, chime.enabled) == (MINI, 8, False)
    assert hub.chimes_for(DOORBELL)[0].tone == 8


async def test_a_first_command_connects_and_names_the_owner(fake: FakeStation) -> None:
    """A write to a station not connected yet connects, reads the list and names the owner."""
    st = _station(fake)
    try:
        await st.async_load_settings()
        await st.async_set_chime_tone(DOORBELL, MINI, 1)
    finally:
        await st.async_close()
    (sent,) = _sent(fake)
    assert request_params(sent)["encrypt_key"] == fake.account_id


async def test_an_enabled_chime_plays_its_new_tone(hub: Station, fake: FakeStation) -> None:
    await hub.async_set_chime_tone(DOORBELL, MINI, 2)
    (sent,) = _sent(fake)
    first = request_params(sent)["chimes"][0]
    assert (first["chime_sn"], first["voice_type"], first["is_play"]) == (MINI, 2, 1)


async def test_a_volume_write_keeps_the_tone_and_plays_an_enabled_chime(
    hub: Station, fake: FakeStation
) -> None:
    chime = await hub.async_set_chime_volume(DOORBELL, MINI, 26)
    (sent,) = _sent(fake)
    assert request_params(sent)["chimes"][0] == _entry(MINI, volume=26, is_play=1)
    assert chime.volume == 26


async def test_a_volume_write_of_a_chime_switched_off_stays_silent(
    hub: Station, fake: FakeStation
) -> None:
    await hub.async_set_chime_enabled(DOORBELL, MINI, False)
    chime = await hub.async_set_chime_volume(DOORBELL, MINI, 1)
    sent = request_params(_sent(fake)[-1])["chimes"][0]
    assert (sent["volume"], sent["enable"], sent["is_play"]) == (1, 0, 0)
    assert (chime.volume, chime.enabled) == (1, False)


async def test_switching_a_chime_on_and_off(hub: Station, fake: FakeStation) -> None:
    await hub.async_set_chime_enabled(DOORBELL, MINI, False)
    await hub.async_set_chime_enabled(DOORBELL, MINI, True)
    off, on = (request_params(s)["chimes"][0] for s in _sent(fake))
    assert (off["enable"], off["is_play"]) == (0, 0)
    assert (on["enable"], on["is_play"]) == (1, 1)
    assert hub.chimes_for(DOORBELL)[0].enabled is True


@pytest.mark.parametrize(
    ("call", "value"),
    [
        ("tone", 10),
        ("tone", -1),
        ("tone", True),
        ("tone", "3"),
        ("volume", 0),
        ("volume", 27),
        ("volume", 13.0),
        ("volume", False),
        ("enabled", 1),
        ("enabled", None),
    ],
)
async def test_a_value_outside_the_chime_s_choices_is_refused_before_sending(
    hub: Station, fake: FakeStation, call: str, value: Any
) -> None:
    method: Callable[..., Any] = getattr(hub, f"async_set_chime_{call}")
    with pytest.raises(ValueError, match="chime"):
        await method(DOORBELL, MINI, value)
    assert not _sent(fake)


async def test_the_volume_range_is_the_chime_s_own(fake: FakeStation) -> None:
    """A chime with the wider range takes 100; a repeater chime is still refused after."""
    st = _station(fake, chimes=[_chime(MINI), _chime(WIFI)])
    try:
        await st.async_update()
        with pytest.raises(UnsupportedError, match="repeater"):
            await st.async_set_chime_volume(DOORBELL, WIFI, 100)
        with pytest.raises(ValueError, match="chime"):
            await st.async_set_chime_volume(DOORBELL, WIFI, 101)
    finally:
        await st.async_close()
    assert not _sent(fake)


@pytest.mark.parametrize("chime_sn", [MINI_2, "T8023P0000000099", DOORBELL])
async def test_a_chime_the_doorbell_does_not_list_is_refused(
    hub: Station, fake: FakeStation, chime_sn: str
) -> None:
    with pytest.raises(UnsupportedError) as caught:
        await hub.async_set_chime_tone(DOORBELL, chime_sn, 1)
    assert caught.value.device_sn == chime_sn
    assert chime_sn not in str(caught.value)
    assert not _sent(fake)


async def test_a_repeater_chime_is_refused(hub: Station, fake: FakeStation) -> None:
    with pytest.raises(UnsupportedError, match="repeater"):
        await hub.async_set_chime_tone(DOORBELL, WIFI, 1)
    assert not _sent(fake)


async def test_enabling_past_the_doorbell_s_limit_is_refused(fake: FakeStation) -> None:
    serials = [f"T8023P00000001{i:02d}" for i in range(8)]
    fake.params.setdefault(0, {})[PARAM] = _stored(*(_entry(s) for s in serials[:7]))
    st = _station(fake, doorbell=LIMITED, chimes=[_chime(s) for s in serials])
    try:
        await st.async_update()
        with pytest.raises(ChimeLimitError) as caught:
            await st.async_set_chime_enabled(LIMITED, serials[7], True)
        assert caught.value.limit == 7
        assert not _sent(fake)
        await st.async_set_chime_enabled(LIMITED, serials[0], True)
        await st.async_set_chime_tone(LIMITED, serials[7], 1)
    finally:
        await st.async_close()
    assert len(_sent(fake)) == 2


async def test_the_generic_write_points_to_the_chime_api(hub: Station, fake: FakeStation) -> None:
    setting = hub.setting(CHIME_SETTING, device_sn=DOORBELL)
    assert (setting.writable, setting.control) == (False, None)
    with pytest.raises(UnsupportedError, match="async_set_chime_tone"):
        await hub.async_set_setting(CHIME_SETTING, {"chimes": []}, device_sn=DOORBELL)
    assert not _sent(fake)


async def test_a_write_without_the_doorbell_s_parameters_is_refused(
    hub: Station, fake: FakeStation
) -> None:
    """The merge must start from what the doorbell holds: no fresh block, no write."""
    del fake.params[1]
    with pytest.raises(CurrentValueUnknownError):
        await hub.async_set_chime_tone(DOORBELL, MINI, 1)
    assert not _sent(fake)


async def test_a_receipt_only_write_is_confirmed_by_reading_the_list_back(
    hub: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station_mod, "READBACK_DELAY", 0.0)
    monkeypatch.setattr(session_mod, "COMMAND_TIMEOUT", 0.3)
    fake.reply_to_settings = False
    chime = await hub.async_set_chime_tone(DOORBELL, MINI, 4)
    assert chime.tone == 4
    assert len(_sent(fake)) == 1


def _reported_after_write(
    hub: Station,
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    alter: Callable[[dict[str, Any]], None],
) -> None:
    """Receipt-only writes; once the list is written, the doorbell reports the changed
    chime's entry as ``alter`` leaves it."""
    monkeypatch.setattr(station_mod, "READBACK_DELAY", 0.0)
    monkeypatch.setattr(session_mod, "COMMAND_TIMEOUT", 0.3)
    fake.reply_to_settings = False
    original = hub.session.async_get_params

    async def reading(*args: Any, **kwargs: Any) -> Any:
        if _sent(fake):
            data = json.loads(fake.params[1][PARAM])
            for entry in data["chimes"]:
                if entry["chime_sn"] == MINI:
                    alter(entry)
            fake.params[1][PARAM] = json.dumps(data, separators=(",", ":"))
        return await original(*args, **kwargs)

    monkeypatch.setattr(hub.session, "async_get_params", reading)


@pytest.mark.parametrize(
    "stored",
    [
        {"is_play": 0},  # played, so the one-shot flag is cleared
        {"chime_mac": "02000000A001", "trigger_type": 0},
        {"voice_type": "4", "volume": "13", "enable": "true"},  # the handler's texts
    ],
    ids=["is_play cleared", "mac and trigger", "texts"],
)
async def test_a_receipt_only_write_counts_when_the_chime_s_switch_volume_and_tone_match(
    hub: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch, stored: dict[str, Any]
) -> None:
    _reported_after_write(hub, fake, monkeypatch, lambda entry: entry.update(stored))
    chime = await hub.async_set_chime_tone(DOORBELL, MINI, 4)
    assert chime.tone == 4
    assert request_params(_sent(fake)[0])["chimes"][0]["is_play"] == 1


@pytest.mark.parametrize(
    "stored",
    [
        {"voice_type": 5},
        {"volume": 12},
        {"enable": 0},
        {"chime_sn": "T8023P0000000099"},  # the written values under another chime
    ],
    ids=["tone", "volume", "switch", "serial"],
)
async def test_a_receipt_only_write_read_back_with_another_value_is_not_applied(
    hub: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch, stored: dict[str, Any]
) -> None:
    _reported_after_write(hub, fake, monkeypatch, lambda entry: entry.update(stored))
    with pytest.raises(CommandNotAppliedError):
        await hub.async_set_chime_tone(DOORBELL, MINI, 4)


async def test_a_chime_leaving_the_account_list_during_a_write_still_returns_its_descriptor(
    fake: FakeStation,
) -> None:
    fake.params.setdefault(0, {})[PARAM] = _stored(_entry(MINI, voice_type=3))
    st = _station(fake)
    account = st._account_list
    assert account is not None
    gone = False

    def devices() -> list[Any]:
        return [d for d in account() if not (gone and d.device_sn == MINI)]

    st._account_list = devices
    original = st.session.async_send_command

    async def send(*args: Any, **kwargs: Any) -> Any:
        nonlocal gone
        gone = True
        return await original(*args, **kwargs)

    try:
        await st.async_update()
        st.session.async_send_command = send  # type: ignore[method-assign]
        chime = await st.async_set_chime_tone(DOORBELL, MINI, 4)
        assert all(c.chime_sn != MINI for c in st.chimes_for(DOORBELL))
    finally:
        await st.async_close()
    assert (chime.chime_sn, chime.tone) == (MINI, 4)


async def test_a_receipt_only_write_the_list_does_not_show_is_not_applied(
    hub: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station_mod, "READBACK_DELAY", 0.0)
    monkeypatch.setattr(session_mod, "COMMAND_TIMEOUT", 0.3)
    fake.reply_to_settings = False
    fake.apply_settings = False
    with pytest.raises(CommandNotAppliedError):
        await hub.async_set_chime_tone(DOORBELL, MINI, 4)
    assert hub.chimes_for(DOORBELL)[0].tone == 3


async def test_a_written_list_updates_the_state_and_tells_the_listeners(hub: Station) -> None:
    events: list[object] = []
    unsubscribe = hub.subscribe(events.append)
    try:
        await hub.async_set_chime_tone(DOORBELL, MINI, 5)
    finally:
        unsubscribe()
    changed = [e for e in events if isinstance(e, ParamChanged) and e.param_id == PARAM]
    assert changed
    assert changed[-1].channel == 1
    assert any(isinstance(e, StationStateChanged) for e in events)
    assert hub.chimes_for(DOORBELL)[0].tone == 5


async def test_writes_to_one_doorbell_run_one_after_the_other(
    hub: Station, fake: FakeStation
) -> None:
    """Two changes at once both land: the second merges into the first's result."""
    async with asyncio.timeout(10):
        await asyncio.gather(
            hub.async_set_chime_tone(DOORBELL, MINI, 6),
            hub.async_set_chime_volume(DOORBELL, MINI, 20),
        )
    last = request_params(_sent(fake)[-1])["chimes"][0]
    assert (last["voice_type"], last["volume"]) == (6, 20)


def test_the_descriptor_types_are_exported() -> None:
    import eufy_home_security as pkg  # noqa: PLC0415 - the lazy export map

    assert pkg.MiniBaseChime.__name__ == "MiniBaseChime"
    assert pkg.ChimeLimitError is ChimeLimitError
    assert dataclasses.is_dataclass(pkg.MiniBaseChime)
