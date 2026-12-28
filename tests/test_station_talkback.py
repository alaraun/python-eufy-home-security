"""Talkback through a station (``Station.talkback``, ``Station.talkback_support``,
``Station.talkback_blockers``), from the generated table: offered, route, the handler's
start and stop, duplex and format; and the settings that keep the talk button off."""

from __future__ import annotations

import dataclasses

import pytest

from eufy_home_security import station as station_module
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.recipes import ConnectType
from eufy_home_security.devices.support import Support
from eufy_home_security.devices.talkback import (
    AUDIO_TYPE_PROPERTY,
    DUPLEX_PROPERTY,
    P2P_FORMAT,
    P2P_HALF_FORMAT,
    StartForm,
    StopForm,
    TalkbackBlocker,
    TalkbackCodec,
    TalkbackDuplex,
    TalkbackProperty,
    TalkbackRoute,
    start_recipe,
    stop_recipe,
    talkback_spec,
)
from eufy_home_security.p2p.params import ParamDump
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
    device_firmware: str = "9.9.9.9",
    device_sn: str | None = None,
    raw: dict[str, object] | None = None,
) -> Station:
    """A HomeBase 3 (``firmware``) with the device ``code`` on ``channel``; ``raw`` is the
    device's cloud entry."""
    hub = CloudDevice(
        device_sn=HB3, device_type=18, name="Hub", p2p_did=SYNTHETIC.did, main_sw_version=firmware
    )
    device = CloudDevice(
        device_sn=device_sn or _serial(code),
        device_type=5,
        name="Door",
        station_sn=HB3,
        channel=channel,
        main_sw_version=device_firmware,
        region=region,
        raw=raw or {},
    )
    return Station(hub, _session(HB3), sub_devices=[device], login_country=lambda: country)


def _standalone(
    code: str, *, country: str | None = "DE", raw: dict[str, object] | None = None
) -> Station:
    serial = _serial(code)
    device = CloudDevice(
        device_sn=serial,
        device_type=5,
        name="Door",
        p2p_did=SYNTHETIC.did,
        station_sn=serial,
        channel=0,
        main_sw_version="9.9.9.9",
        raw=raw or {},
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


def test_the_webrtc_route_without_a_live_call_is_not_supported() -> None:
    """A T8224 behind a HomeBase 3 in the firmware window the app routes over WebRTC, on a
    station without a live-call opener."""
    station = _hub("T8224", firmware="3.8.7.4")
    sn = _serial("T8224")
    talk = station.talkback(sn)
    assert talk is not None
    assert talk.route is TalkbackRoute.WEBRTC
    assert talk.supported_p2p_format is None
    evidence = station.talkback_support(sn)
    assert evidence.support is Support.UNKNOWN
    assert "talks to a T8224 behind a HB3 station over WebRTC" in evidence.source


def test_half_duplex_is_declared_as_push_to_talk() -> None:
    station = _hub("T8160")
    sn = _serial("T8160")
    talk = station.talkback(sn)
    assert talk is not None
    assert (talk.duplex, talk.format, talk.push_to_talk) == (
        TalkbackDuplex.HALF,
        P2P_HALF_FORMAT,
        True,
    )
    evidence = station.talkback_support(sn)
    assert evidence.support is Support.DECLARED
    assert evidence.source == (
        "the eufy app talks to a T8160 behind a HB3 station over P2P in half duplex "
        "(push-to-talk) with start 1005 and stop 1006 (declared, eufy app; not verified on "
        "hardware)"
    )


@pytest.mark.parametrize(
    ("firmware", "duplex"),
    [("3.3.6.0", TalkbackDuplex.HALF), ("3.4.3.0", TalkbackDuplex.FULL)],
)
def test_a_t8170_takes_its_mode_from_its_firmware(firmware: str, duplex: TalkbackDuplex) -> None:
    """The full-duplex variant needs firmware 3.4.3.0 and serial character 7 other than 2."""
    sn = "T8170P1000054321"
    station = _hub("T8170", device_firmware=firmware, device_sn=sn)
    talk = station.talkback(sn)
    assert talk is not None
    assert talk.duplex is duplex
    evidence = station.talkback_support(sn)
    assert evidence.support is Support.DECLARED
    assert f"over P2P in {duplex.value} duplex" in evidence.source


def test_half_duplex_without_an_aac_lc_codec_is_not_described(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pcm = TalkbackProperty(identifier=AUDIO_TYPE_PROPERTY, default="2", available=(), read=())
    half = TalkbackProperty(identifier=DUPLEX_PROPERTY, default="1", available=(), read=())
    _patched_spec(monkeypatch, duplex=(half,), audio_type=(pcm,))
    evidence = _hub("T8210").talkback_support(_serial("T8210"))
    assert evidence.support is Support.UNKNOWN
    assert evidence.source == (
        "the eufy app talks to a T8210 in half duplex with pcm audio, which this library "
        "does not send"
    )


def test_a_skipped_command_sends_no_recipe() -> None:
    """The T8420 sends no start or stop; its speaker is half duplex PCM, so not described."""
    station = _standalone("T8420")
    talk = station.talkback(_serial("T8420"))
    assert talk is not None
    assert talk.skip_command
    assert (talk.start, talk.stop) == (None, None)
    assert talk.duplex is TalkbackDuplex.HALF
    assert talk.codec is TalkbackCodec.PCM
    assert talk.format is None
    evidence = station.talkback_support(_serial("T8420"))
    assert evidence.support is Support.UNKNOWN
    assert "in half duplex with pcm audio" in evidence.source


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


def _reporting(station: Station, monkeypatch: pytest.MonkeyPatch, block: dict[int, str]) -> None:
    dump = ParamDump()
    dump.devices = {255: {}, 1: block}
    monkeypatch.setattr(station.session, "merged_params", lambda: dump)


@pytest.mark.parametrize(
    ("block", "blockers"),
    [
        ({1241: "1", 1240: "1"}, ()),
        ({1241: "0", 1240: "1"}, (TalkbackBlocker.SPEAKER_OFF,)),
        ({1241: "1", 1240: "0"}, (TalkbackBlocker.MICROPHONE_OFF,)),
        ({1241: "0", 1240: "0"}, (TalkbackBlocker.SPEAKER_OFF, TalkbackBlocker.MICROPHONE_OFF)),
        ({1241: "", 1240: "1"}, (TalkbackBlocker.SPEAKER_OFF,)),  # the read map's "" is off
        ({1241: "7", 1240: "1"}, ()),  # a value the read map cannot place blocks nothing
        ({}, ()),  # not reported: the model's default, on for a T8160
    ],
    ids=[
        "both-on",
        "speaker-off",
        "microphone-off",
        "both-off",
        "empty-is-off",
        "unreadable-is-not-a-blocker",
        "not-reported",
    ],
)
def test_talkback_blockers_name_the_switched_off_speaker_and_microphone(
    monkeypatch: pytest.MonkeyPatch,
    block: dict[int, str],
    blockers: tuple[TalkbackBlocker, ...],
) -> None:
    station = _hub("T8160")
    _reporting(station, monkeypatch, block)
    assert station.talkback_blockers(_serial("T8160")) == blockers
    # state, not support: the grade stays as it is
    assert station.talkback_support(_serial("T8160")).support is Support.DECLARED


def test_talkback_blockers_of_a_standalone_device_read_its_own_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    station = _standalone("T8160")
    dump = ParamDump()
    dump.devices = {255: {1241: "0"}}
    monkeypatch.setattr(station.session, "merged_params", lambda: dump)
    assert station.talkback_blockers(_serial("T8160")) == (TalkbackBlocker.SPEAKER_OFF,)


_BOTH = (TalkbackBlocker.SPEAKER_OFF, TalkbackBlocker.MICROPHONE_OFF)
# Talkback products whose thing description defaults the speaker or microphone switch to off.
_DEFAULT_OFF = [
    ("T8E00", _BOTH),
    ("T8E00E", _BOTH),
    ("T8P00", _BOTH),
    ("T8P10", _BOTH),
    ("T7100", _BOTH),
    ("T8217", (TalkbackBlocker.MICROPHONE_OFF,)),
    ("T8790", _BOTH),  # read marked no_default; the app's button reads the default anyway
]


def _pn(code: str, *params: tuple[int, str]) -> dict[str, object]:
    """A cloud entry naming ``code`` with ``params`` as its parameter snapshot."""
    return {
        "device_new_pn": code,
        "params": [{"param_type": p, "param_value": v} for p, v in params],
    }


def _station_block(
    station: Station, monkeypatch: pytest.MonkeyPatch, block: dict[int, str]
) -> None:
    dump = ParamDump()
    dump.devices = {255: block}
    monkeypatch.setattr(station.session, "merged_params", lambda: dump)


@pytest.mark.parametrize(("code", "blockers"), _DEFAULT_OFF, ids=[c for c, _ in _DEFAULT_OFF])
def test_an_unreported_switch_reads_the_models_default_on_a_standalone_device(
    monkeypatch: pytest.MonkeyPatch, code: str, blockers: tuple[TalkbackBlocker, ...]
) -> None:
    """Nothing reported: the app's button reads the thing description's default."""
    station = _standalone(code, raw=_pn(code))
    _station_block(station, monkeypatch, {})
    assert station.talkback_blockers(_serial(code)) == blockers


@pytest.mark.parametrize(("code", "blockers"), _DEFAULT_OFF, ids=[c for c, _ in _DEFAULT_OFF])
def test_an_unreported_switch_reads_the_models_default_behind_a_homebase(
    monkeypatch: pytest.MonkeyPatch, code: str, blockers: tuple[TalkbackBlocker, ...]
) -> None:
    station = _hub(code, raw=_pn(code))
    _reporting(station, monkeypatch, {})
    assert station.talkback_blockers(_serial(code)) == blockers


@pytest.mark.parametrize("paired", [False, True], ids=["standalone", "behind-a-homebase"])
def test_a_reported_on_overrides_a_default_off(
    monkeypatch: pytest.MonkeyPatch, paired: bool
) -> None:
    block = {1241: "1", 1240: "1"}
    if paired:
        station = _hub("T8E00", raw=_pn("T8E00"))
        _reporting(station, monkeypatch, block)
    else:
        station = _standalone("T8E00", raw=_pn("T8E00"))
        _station_block(station, monkeypatch, block)
    assert station.talkback_blockers(_serial("T8E00")) == ()


@pytest.mark.parametrize(
    ("block", "blockers"),
    [
        ({}, (TalkbackBlocker.SPEAKER_OFF,)),  # the cloud's copy over the default (on)
        ({1241: "1"}, ()),  # the station's block over the cloud's copy
    ],
    ids=["cloud-copy", "block-first"],
)
def test_a_paired_device_reads_the_clouds_copy_where_its_block_is_silent(
    monkeypatch: pytest.MonkeyPatch, block: dict[int, str], blockers: tuple[TalkbackBlocker, ...]
) -> None:
    station = _hub("T8160", raw=_pn("T8160", (1241, "0"), (1240, "1")))
    _reporting(station, monkeypatch, block)
    assert station.talkback_blockers(_serial("T8160")) == blockers


def test_no_blockers_before_a_state_for_unpaired_devices_or_models_without_the_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    station = _hub("T8160")
    assert station.state is None
    assert station.talkback_blockers(_serial("T8160")) == ()
    assert _hub("T8E00", raw=_pn("T8E00")).talkback_blockers(_serial("T8E00")) == ()
    _reporting(station, monkeypatch, {1241: "0", 1240: "0"})
    assert station.talkback_blockers("T8160P9000099999") == ()
    assert station.talkback_blockers(HB3) == ()  # the HomeBase has neither setting
