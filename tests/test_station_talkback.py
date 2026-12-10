"""Talkback through a station (``Station.talkback``, ``Station.talkback_support``), from
the generated table: offered, route, the handler's start and stop, duplex and format."""

from __future__ import annotations

import dataclasses

import pytest

from eufy_home_security import station as station_module
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.recipes import ConnectType
from eufy_home_security.devices.support import Support
from eufy_home_security.devices.talkback import (
    DUPLEX_PROPERTY,
    P2P_FORMAT,
    StartForm,
    StopForm,
    TalkbackCodec,
    TalkbackDuplex,
    TalkbackProperty,
    TalkbackRoute,
    start_recipe,
    stop_recipe,
    talkback_spec,
)
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC

HB3 = SYNTHETIC.station_sn


def _serial(code: str) -> str:
    return f"{code}P2000054321"


async def _credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
    raise AssertionError("no session is opened")


def _session(serial: str) -> StationSession:
    return StationSession(serial, _credentials, host="127.0.0.1", port=9)


def _hub(
    code: str,
    *,
    firmware: str = "3.8.2.8",
    country: str | None = "DE",
    region: str | None = None,
    channel: int | None = 1,
) -> Station:
    """A HomeBase 3 (``firmware``) with the device ``code`` on ``channel``."""
    hub = CloudDevice(
        device_sn=HB3, device_type=18, name="Hub", p2p_did=SYNTHETIC.did, main_sw_version=firmware
    )
    device = CloudDevice(
        device_sn=_serial(code),
        device_type=5,
        name="Door",
        station_sn=HB3,
        channel=channel,
        main_sw_version="9.9.9.9",
        region=region,
    )
    return Station(hub, _session(HB3), sub_devices=[device], login_country=lambda: country)


def _standalone(code: str, *, country: str | None = "DE") -> Station:
    serial = _serial(code)
    device = CloudDevice(
        device_sn=serial,
        device_type=5,
        name="Door",
        p2p_did=SYNTHETIC.did,
        station_sn=serial,
        channel=0,
        main_sw_version="9.9.9.9",
    )
    return Station(device, _session(serial), login_country=lambda: country)


def test_a_doorbell_behind_a_homebase_3_talks_over_p2p_with_1005_and_1006() -> None:
    station = _hub("T8210")
    sn = _serial("T8210")
    talk = station.talkback(sn)
    assert talk is not None
    assert talk.offered is True
    assert talk.route is TalkbackRoute.P2P
    assert talk.connect is ConnectType.HB3
    assert talk.start == start_recipe(StartForm.TALKBACK_VALUE)
    assert talk.stop == stop_recipe(StopForm.TALKBACK)
    assert talk.duplex is TalkbackDuplex.FULL
    assert talk.codec is TalkbackCodec.AAC_LC
    assert talk.format is P2P_FORMAT
    assert talk.target == (HB3, 1)
    evidence = station.talkback_support(sn)
    assert evidence.support is Support.DECLARED
    assert "behind a HB3 station over P2P in full duplex" in evidence.source
    assert "start 1005 and stop 1006" in evidence.source


def test_a_device_whose_channel_the_cloud_does_not_report_is_not_described() -> None:
    """Without a channel the descriptor names no camera, so talkback cannot be used."""
    station = _hub("T8210", channel=None)
    sn = _serial("T8210")
    talk = station.talkback(sn)
    assert talk is not None
    assert talk.supported_p2p_format is P2P_FORMAT
    assert talk.target is None
    evidence = station.talkback_support(sn)
    assert evidence.support is Support.UNKNOWN
    assert evidence.source == "the cloud reports no channel for this T8210"


@pytest.mark.parametrize(
    ("code", "firmware", "country", "reason"),
    [
        ("T8210", "3.8.2.8", None, "(cannot tell: country unknown)"),
        ("T8224", "3.8.7.4", "DE", "talks to a T8224 behind a HB3 station over WebRTC"),
    ],
    ids=["country-unknown", "webrtc"],
)
def test_without_a_channel_the_other_reason_comes_first(
    code: str, firmware: str, country: str | None, reason: str
) -> None:
    station = _hub(code, firmware=firmware, country=country, channel=None)
    evidence = station.talkback_support(_serial(code))
    assert evidence.support is Support.UNKNOWN
    assert reason in evidence.source


def test_a_standalone_doorbell_starts_with_the_1700_sub_commands() -> None:
    station = _standalone("T8214")
    talk = station.talkback(_serial("T8214"))
    assert talk is not None
    assert talk.connect is ConnectType.SINGLE
    assert talk.start == start_recipe(StartForm.DOORBELL)
    evidence = station.talkback_support(_serial("T8214"))
    assert evidence.support is Support.DECLARED
    assert "start 1700/1001 and stop 1700/1002" in evidence.source


def test_the_login_scopes_country_comes_before_the_accounts() -> None:
    """A device listed under an extra country's scope reads that country."""
    station = _hub("T8210", country="DE", region="eu:OM")
    talk = station.talkback(_serial("T8210"))
    assert talk is not None
    assert talk.offered is False


@pytest.mark.parametrize(("country", "reason"), [("OM", "not met"), (None, "cannot tell")])
def test_where_the_app_does_not_offer_it(country: str | None, reason: str) -> None:
    station = _hub("T8210", country=country)
    evidence = station.talkback_support(_serial("T8210"))
    assert evidence.support is Support.UNKNOWN
    assert f"({reason}: country {country or 'unknown'})" in evidence.source
    assert "start_intercom" in evidence.source


def test_the_webrtc_route_is_not_described() -> None:
    """A T8224 behind a HomeBase 3 in the firmware window the app routes over WebRTC."""
    station = _hub("T8224", firmware="3.8.7.4")
    sn = _serial("T8224")
    talk = station.talkback(sn)
    assert talk is not None
    assert talk.route is TalkbackRoute.WEBRTC
    assert talk.format is None
    evidence = station.talkback_support(sn)
    assert evidence.support is Support.UNKNOWN
    assert "talks to a T8224 behind a HB3 station over WebRTC" in evidence.source


def test_half_duplex_is_not_described() -> None:
    station = _hub("T8160")
    evidence = station.talkback_support(_serial("T8160"))
    assert evidence.support is Support.UNKNOWN
    assert "in half duplex" in evidence.source


def test_a_skipped_command_sends_no_recipe() -> None:
    """The T8420 sends no start or stop; its speaker is half duplex PCM, so not described."""
    station = _standalone("T8420")
    talk = station.talkback(_serial("T8420"))
    assert talk is not None
    assert talk.skip_command
    assert (talk.start, talk.stop) == (None, None)
    assert talk.duplex is TalkbackDuplex.HALF
    assert talk.codec is TalkbackCodec.PCM
    assert station.talkback_support(_serial("T8420")).support is Support.UNKNOWN


def test_a_device_without_talkback_and_an_unpaired_one() -> None:
    station = _hub("T8210")
    assert station.talkback(HB3) is None
    evidence = station.talkback_support(HB3)
    assert evidence.support is Support.UNKNOWN
    assert "declares no start_intercom" in evidence.source
    assert station.talkback("T8210P9000099999") is None
    assert station.talkback_support("T8210P9000099999").support is Support.UNKNOWN


def _patched_spec(monkeypatch: pytest.MonkeyPatch, **changes: object) -> None:
    spec = talkback_spec("T8210")
    assert spec is not None
    patched = dataclasses.replace(spec, **changes)  # type: ignore[arg-type]
    monkeypatch.setattr(station_module, "talkback_spec", lambda code: patched)


def test_a_mode_the_value_does_not_name_is_not_described(monkeypatch: pytest.MonkeyPatch) -> None:
    odd = TalkbackProperty(identifier=DUPLEX_PROPERTY, default="7", available=(), read=())
    _patched_spec(monkeypatch, duplex=(odd,))
    evidence = _hub("T8210").talkback_support(_serial("T8210"))
    assert evidence.support is Support.UNKNOWN
    assert "in an unknown mode" in evidence.source


def test_a_start_without_a_library_form_is_not_described(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec = talkback_spec("T8210")
    assert spec is not None
    _patched_spec(monkeypatch, start={**spec.start, ConnectType.HB3: None})
    evidence = _hub("T8210").talkback_support(_serial("T8210"))
    assert evidence.support is Support.UNKNOWN
    assert "starts or stops talkback behind a HB3 station in a way" in evidence.source


def test_a_full_duplex_device_without_commands_is_declared(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A skipped start and stop is the app's way, not a missing library form."""
    _patched_spec(monkeypatch, skip_command=True)
    station = _hub("T8210")
    talk = station.talkback(_serial("T8210"))
    assert talk is not None
    assert (talk.start, talk.stop) == (None, None)
    evidence = station.talkback_support(_serial("T8210"))
    assert evidence.support is Support.DECLARED
    assert "over P2P in full duplex without a start or stop command" in evidence.source
