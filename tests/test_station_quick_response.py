"""Doorbell quick responses through a station (``Station.quick_response_support``,
``async_quick_responses``, ``async_play_quick_response``), per product group of the
generated table, against the fake station's strict quick-response doorbell."""

from __future__ import annotations

import dataclasses
import logging
import re
from collections.abc import AsyncIterator

import pytest

from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.conditions import Condition
from eufy_home_security.devices.quick_response import (
    ListForm,
    PlayForm,
    QuickResponse,
    QuickResponseActions,
    QuickResponseList,
    QuickResponsePlay,
)
from eufy_home_security.devices.support import Support
from eufy_home_security.exceptions import (
    CommandRejectedError,
    CommandUnsupportedError,
    QuickResponseUnsupportedError,
)
from eufy_home_security.p2p.did import static_key
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.station import Station
from eufy_home_security.station import quick_response as station_quick_response
from eufy_home_security.testing import SYNTHETIC, FakeQuickResponses, FakeStation

VOICES = [
    {"voice_id": 1, "voice_name": "Leave it at the door", "voice_path": "/v/1.aac"},
    {"voice_id": "101", "voice_name": "Own recording"},
]
HB3 = SYNTHETIC.station_sn
HB2 = SYNTHETIC.homebase2_station_sn


def _serial(code: str) -> str:
    return f"{code}P2000054321"


@pytest.fixture
async def fake() -> AsyncIterator[FakeStation]:
    station = FakeStation()
    await station.start()
    yield station
    station.stop()
    assert not station.quick_response_refused


def _session(fake: FakeStation, serial: str) -> StationSession:
    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    return StationSession(serial, credentials, host="127.0.0.1", port=fake.discovery_port)


def _hub(
    fake: FakeStation, code: str, *, station: str = HB3, firmware: str | None = "3.8.2.8"
) -> Station:
    """A station ``station`` (firmware ``firmware``) with the doorbell ``code`` on channel 1."""
    fake.serial = station
    fake.static_key = static_key(station, fake.did)
    fake.quick_responses[1] = FakeQuickResponses(channel=1, voice_list=VOICES)
    hub = CloudDevice(
        device_sn=station,
        device_type=18,
        name="Hub",
        p2p_did=SYNTHETIC.did,
        main_sw_version=firmware,
    )
    doorbell = CloudDevice(
        device_sn=_serial(code),
        device_type=5,
        name="Door",
        station_sn=station,
        channel=1,
        main_sw_version="9.9.9.9",
    )
    return Station(hub, _session(fake, station), sub_devices=[doorbell])


def _standalone(fake: FakeStation, code: str, *, channel: int | None = 0) -> Station:
    """The doorbell ``code`` on its own, the cloud listing it on ``channel`` (None: no
    channel; the fake doorbell then answers on -1, the channel the client names)."""
    serial = _serial(code)
    fake.serial = serial
    fake.static_key = static_key(serial, fake.did)
    named = -1 if channel is None else channel
    fake.quick_responses[named] = FakeQuickResponses(channel=named, voice_list=VOICES)
    device = CloudDevice(
        device_sn=serial,
        device_type=5,
        name="Door",
        p2p_did=SYNTHETIC.did,
        station_sn=serial,
        channel=channel,
        main_sw_version="9.9.9.9",
    )
    return Station(device, _session(fake, serial))


async def _play_and_list(station: Station, fake: FakeStation, device_sn: str, ch: int) -> None:
    try:
        responses = await station.async_quick_responses(device_sn)
        await station.async_play_quick_response(device_sn, responses[1].voice_id)
    finally:
        await station.async_close()
    assert responses == (
        QuickResponse(1, "Leave it at the door", "/v/1.aac"),
        QuickResponse(101, "Own recording"),
    )
    assert station.quick_responses(device_sn) == responses
    assert fake.quick_responses[ch].plays == [101]
    assert fake.ecb_received[-1] == (1706, ch, 101)


# ── group A: offered behind the stations and firmware the thing description names ──


@pytest.mark.parametrize(
    ("station", "firmware"),
    [(HB3, "3.8.2.8"), (HB3, "3.10.0.0"), (HB2, "3.4.1.8")],
    ids=["hb3-at-bound", "hb3-above", "hb2-at-bound"],
)
async def test_a_station_gated_doorbell_behind_a_named_station_plays(
    fake: FakeStation, station: str, firmware: str
) -> None:
    hub = _hub(fake, "T8210", station=station, firmware=firmware)
    device_sn = _serial("T8210")
    assert hub.quick_response_support(device_sn).support is Support.DECLARED
    assert hub.quick_response_list_support(device_sn).support is Support.DECLARED
    await _play_and_list(hub, fake, device_sn, 1)


@pytest.mark.parametrize(
    ("firmware", "verdict"),
    [("3.8.2.7", "not met"), (None, "not met")],
    ids=["below-the-bound", "firmware-unknown"],
)
async def test_a_station_gated_doorbell_below_the_bound_is_refused_before_sending(
    fake: FakeStation, firmware: str | None, verdict: str
) -> None:
    hub = _hub(fake, "T8210", firmware=firmware)
    device_sn = _serial("T8210")
    evidence = hub.quick_response_support(device_sn)
    assert evidence.support is Support.UNKNOWN
    assert "parent_sn RE T8030 and parent_version >= 3.8.2.8" in evidence.source
    assert f"({verdict}: firmware 9.9.9.9 behind a HB3 station" in evidence.source
    assert f"station firmware {firmware or 'unknown'})" in evidence.source
    try:
        with pytest.raises(QuickResponseUnsupportedError) as raised:
            await hub.async_play_quick_response(device_sn, 1)
        assert raised.value.reason == evidence.source
        assert raised.value.device_sn == device_sn
        with pytest.raises(QuickResponseUnsupportedError):
            await hub.async_quick_responses(device_sn)
    finally:
        await hub.async_close()
    assert (fake.ecb_received, fake.received) == ([], [])


async def test_a_station_gated_doorbell_on_its_own_is_refused(fake: FakeStation) -> None:
    station = _standalone(fake, "T8210")
    evidence = station.quick_response_support(station.serial)
    await station.async_close()
    assert evidence.support is Support.UNKNOWN
    assert "on its own" in evidence.source


async def test_a_doorbell_declaring_no_list_plays_but_lists_nothing(fake: FakeStation) -> None:
    hub = _hub(fake, "T8221")
    device_sn = _serial("T8221")
    assert hub.quick_response_support(device_sn).support is Support.DECLARED
    listing = hub.quick_response_list_support(device_sn)
    assert listing.support is Support.UNKNOWN
    assert "no device-held list" in listing.source
    try:
        with pytest.raises(QuickResponseUnsupportedError, match="no device-held list"):
            await hub.async_quick_responses(device_sn)
        await hub.async_play_quick_response(device_sn, 3)
    finally:
        await hub.async_close()
    assert fake.quick_responses[1].plays == [3]
    assert fake.received == []


# ── group B: no gate ─────────────────────────────────────────────────────────


async def test_an_ungated_doorbell_plays_behind_a_station_of_unknown_firmware(
    fake: FakeStation,
) -> None:
    hub = _hub(fake, "T8214", firmware=None)
    device_sn = _serial("T8214")
    assert hub.quick_response_support(device_sn).support is Support.DECLARED
    await _play_and_list(hub, fake, device_sn, 1)


async def test_an_ungated_doorbell_on_its_own_plays_on_its_own_channel(fake: FakeStation) -> None:
    station = _standalone(fake, "T8214")
    assert station.quick_response_support(station.serial).support is Support.DECLARED
    await _play_and_list(station, fake, station.serial, 0)
    assert fake.received[-1]["mChannel"] == 0


async def test_an_ungated_doorbell_on_its_own_without_a_channel_lists_as_the_station(
    fake: FakeStation,
) -> None:
    """The list goes to the station itself: a doorbell the cloud gives no channel is named
    -1 (255 in the header), as every command to it."""
    station = _standalone(fake, "T8214", channel=None)
    try:
        responses = await station.async_quick_responses(station.serial)
    finally:
        await station.async_close()
    assert [r.voice_id for r in responses] == [1, 101]
    assert (fake.received[-1]["mChannel"], fake.received_header_channels[-1]) == (-1, 255)


async def test_another_doorbells_list_is_neither_returned_nor_cached(fake: FakeStation) -> None:
    """A list notify for doorbell 2 (a late answer to an earlier query) arriving before
    doorbell 1's own answer."""
    hub = _hub(fake, "T8214")
    device_sn = _serial("T8214")
    fake.quick_responses[1].prelude = [
        {"cmd": 6237, "mChannel": 2, "payload": {"voice_list": [{"voice_id": 99}]}}
    ]
    try:
        responses = await hub.async_quick_responses(device_sn)
    finally:
        await hub.async_close()
    assert [r.voice_id for r in responses] == [1, 101]
    assert hub.quick_responses(device_sn) == responses


async def test_a_handler_passing_the_id_on_as_text_is_read_as_the_app_reads_it(
    fake: FakeStation,
) -> None:
    """``+7`` is no integer to the handlers that read one, so only a list passed on as
    text reads it (as the app's integer field does)."""
    hub = _hub(fake, "T8531")
    fake.quick_responses[1].voice_list = [{"voice_id": "+7", "voice_name": "Hi"}]
    try:
        responses = await hub.async_quick_responses(_serial("T8531"))
    finally:
        await hub.async_close()
    assert responses == (QuickResponse(7, "Hi"),)


async def test_a_doorbell_the_app_reaches_over_webrtc_is_refused(fake: FakeStation) -> None:
    """A T8223 behind a HomeBase 3 in the firmware window the eufy app routes over WebRTC."""
    hub = _hub(fake, "T8223", firmware="3.8.2.8")
    evidence = hub.quick_response_support(_serial("T8223"))
    await hub.async_close()
    assert evidence.support is Support.UNKNOWN
    assert "over WebRTC" in evidence.source
    newer = _hub(fake, "T8223", firmware="4.9.9.9")
    assert newer.quick_response_support(_serial("T8223")).support is Support.DECLARED
    await newer.async_close()


# ── groups C, D, E and other devices: refused with the reason ────────────────


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        ("T8400", "the T8400 handler sends no play_quickresponse_p2p (the eufy app sends nothing)"),
        ("T8203", "the T8203 thing description declares no play_quickresponse_p2p"),
        ("T8200", "the T8200 thing description declares no play_quickresponse_p2p"),
        ("T8160", "the T8160 thing description declares no play_quickresponse_p2p"),
    ],
    ids=["handler-sends-nothing", "list-only", "legacy-only", "no-quick-responses"],
)
async def test_a_device_without_the_apps_play_is_refused(
    fake: FakeStation, code: str, reason: str
) -> None:
    hub = _hub(fake, code)
    device_sn = _serial(code)
    support = (hub.quick_response_support(device_sn), hub.quick_response_list_support(device_sn))
    try:
        with pytest.raises(QuickResponseUnsupportedError, match=re.escape(reason)):
            await hub.async_play_quick_response(device_sn, 1)
        with pytest.raises(QuickResponseUnsupportedError, match=re.escape(reason)):
            await hub.async_quick_responses(device_sn)
    finally:
        await hub.async_close()
    assert [e.support for e in support] == [Support.UNKNOWN, Support.UNKNOWN]
    assert reason in support[0].source
    assert (fake.ecb_received, fake.received) == ([], [])


async def test_a_gate_the_client_cannot_decide_refuses(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A condition input the client lacks (None) refuses as a failing one does."""
    hub = _hub(fake, "T8210")
    device_sn = _serial("T8210")
    unit = dataclasses.replace(hub._condition_unit(device_sn), parent_firmware=None)
    monkeypatch.setattr(hub, "_condition_unit", lambda serial: unit)
    evidence = hub.quick_response_support(device_sn)
    await hub.async_close()
    assert evidence.support is Support.UNKNOWN
    assert "(cannot tell: firmware 9.9.9.9" in evidence.source


async def test_the_list_actions_own_gate_applies_to_the_list_only(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    gated = QuickResponseList(
        form=ListForm.NOTIFY_6237,
        available=((Condition(kind="parent_sn", qualifier="RE", value="T9ZZ9"),),),
        id_text=False,
    )
    play = QuickResponsePlay(form=PlayForm.ECB_1706, available=())
    actions = QuickResponseActions(play=play, list=gated)
    monkeypatch.setattr(station_quick_response, "quick_response_actions", lambda code: actions)
    hub = _hub(fake, "T8214")
    device_sn = _serial("T8214")
    support = (hub.quick_response_support(device_sn), hub.quick_response_list_support(device_sn))
    await hub.async_close()
    assert [e.support for e in support] == [Support.DECLARED, Support.UNKNOWN]
    assert "offers get_quickresponse_list_p2p on a T8214 only where parent_sn RE T9ZZ9" in (
        support[1].source
    )


async def test_a_device_not_paired_here_is_refused(fake: FakeStation) -> None:
    hub = _hub(fake, "T8214")
    evidence = hub.quick_response_support(_serial("T8210"))
    try:
        with pytest.raises(QuickResponseUnsupportedError, match="not paired"):
            await hub.async_play_quick_response(_serial("T8210"), 1)
    finally:
        await hub.async_close()
    assert evidence.support is Support.UNKNOWN


# ── answers ──────────────────────────────────────────────────────────────────


async def test_a_malformed_list_is_no_responses_with_a_warning(
    fake: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    hub = _hub(fake, "T8214")
    fake.quick_responses[1].voice_list = [{"voice_id": 1}, {"voice_name": "no id"}]
    device_sn = _serial("T8214")
    try:
        with caplog.at_level(logging.WARNING):
            assert await hub.async_quick_responses(device_sn) == ()
            assert await hub.async_quick_responses(device_sn) == ()
    finally:
        await hub.async_close()
    assert hub.quick_responses(device_sn) == ()
    warnings = [r for r in caplog.records if "shows as empty" in r.getMessage()]
    assert len(warnings) == 1


async def test_nothing_is_cached_before_the_first_read(fake: FakeStation) -> None:
    hub = _hub(fake, "T8214")
    assert hub.quick_responses(_serial("T8214")) is None
    await hub.async_close()


@pytest.mark.parametrize(
    ("code", "error"), [(-103, CommandUnsupportedError), (-110, CommandRejectedError)]
)
async def test_a_refused_play_raises_the_stations_code(
    fake: FakeStation, code: int, error: type[CommandRejectedError]
) -> None:
    hub = _hub(fake, "T8214")
    fake.quick_responses[1].play_code = code
    try:
        with pytest.raises(CommandRejectedError) as raised:
            await hub.async_play_quick_response(_serial("T8214"), 1)
    finally:
        await hub.async_close()
    assert (type(raised.value), raised.value.code) == (error, code)


@pytest.mark.parametrize("voice_id", [True, 2**31, -(2**31) - 1, "1", 1.0])
async def test_a_voice_id_outside_32_bits_is_refused_before_sending(
    fake: FakeStation, voice_id: object
) -> None:
    hub = _hub(fake, "T8214")
    try:
        with pytest.raises(ValueError, match="voice_id must be a 32-bit int"):
            await hub.async_play_quick_response(_serial("T8214"), voice_id)  # type: ignore[arg-type]
    finally:
        await hub.async_close()
    assert fake.ecb_received == []


async def test_any_32_bit_voice_id_is_sent(fake: FakeStation) -> None:
    hub = _hub(fake, "T8214")
    try:
        await hub.async_play_quick_response(_serial("T8214"), -1)
        await hub.async_play_quick_response(_serial("T8214"), 2**31 - 1)
    finally:
        await hub.async_close()
    assert fake.quick_responses[1].plays == [0xFFFFFFFF, 2**31 - 1]
