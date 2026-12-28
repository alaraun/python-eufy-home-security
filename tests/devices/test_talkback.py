"""The generated talkback table (devices/_talkback_data.py) and its lookups."""

from __future__ import annotations

import dataclasses
import subprocess
import sys
from pathlib import Path

import pytest

from eufy_home_security.devices import talkback
from eufy_home_security.devices.command_types import command_name
from eufy_home_security.devices.conditions import Condition, ConditionUnit
from eufy_home_security.devices.recipes import PARENT_CONNECT_TYPES, ConnectType
from eufy_home_security.devices.rtc_routes import RtcCommandRoute
from eufy_home_security.devices.talkback import (
    AUDIO_TYPE_PROPERTY,
    DUPLEX_PROPERTY,
    HALF_DUPLEX_TALK_LIMIT,
    P2P_FORMAT,
    P2P_HALF_FORMAT,
    RTC_FORMAT,
    StartForm,
    StopForm,
    TalkbackCodec,
    TalkbackDuplex,
    TalkbackProperty,
    TalkbackRoute,
    codec_of,
    duplex_of,
    property_value,
    recipe_ids,
    start_recipe,
    stop_recipe,
    talk_call,
    talkback_of,
    talkback_products,
    talkback_spec,
)
from eufy_home_security.testing import SYNTHETIC

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / ".work" / "cache" / "things_all"
KINDS = {ConnectType.SINGLE, *PARENT_CONNECT_TYPES.values()}


def _unit(
    *, serial: str = "T8210P2000054321", firmware: str | None = "9.9.9.9", country: str | None
) -> ConditionUnit:
    return ConditionUnit(
        serial=serial,
        parent_serial=SYNTHETIC.station_sn,
        firmware=firmware,
        parent_firmware="3.8.2.8",
        country=country,
    )


def test_every_listed_product_names_a_form_for_every_connect_type() -> None:
    assert len(talkback_products()) > 50
    for code in talkback_products():
        spec = talkback_spec(code)
        assert spec is not None
        assert code == code.upper()
        assert set(spec.start) == KINDS == set(spec.stop), code


@pytest.mark.parametrize(
    ("code", "connect", "start", "stop"),
    [
        # a doorbell behind a station: 1005 with a value, then 1006
        ("T8210", ConnectType.HB3, StartForm.TALKBACK_VALUE, StopForm.TALKBACK),
        ("T8210", ConnectType.SINGLE, StartForm.TALKBACK_VALUE, StopForm.TALKBACK),
        # standalone: the 1700 doorbell sub-commands; behind a station: bare 1005/1006
        ("T8214", ConnectType.SINGLE, StartForm.DOORBELL, StopForm.DOORBELL),
        ("T8214", ConnectType.HB3, StartForm.TALKBACK, StopForm.TALKBACK),
        ("T8425", ConnectType.NVR, StartForm.TALKBACK, StopForm.TALKBACK),
    ],
)
def test_the_handlers_start_and_stop(
    code: str, connect: ConnectType, start: StartForm, stop: StopForm
) -> None:
    spec = talkback_spec(code.lower())
    assert spec is not None
    assert spec.start[connect] is start
    assert spec.stop[connect] is stop


@pytest.mark.parametrize(
    ("recipe", "handler"),
    [
        (start_recipe(StartForm.TALKBACK), {"cmd": 1005}),
        (start_recipe(StartForm.TALKBACK_VALUE), {"cmd": 1005, "params": {"value": 0}}),
        (start_recipe(StartForm.DOORBELL), {"cmd": 1700, "subCmd": 1001}),
        (stop_recipe(StopForm.TALKBACK), {"cmd": 1006}),
        (stop_recipe(StopForm.DOORBELL), {"cmd": 1700, "subCmd": 1002}),
    ],
)
def test_each_form_is_the_handlers_request(recipe: object, handler: dict[str, object]) -> None:
    assert recipe.as_handler_dict() == handler  # type: ignore[attr-defined]


def test_the_talkback_frame_types_are_the_catalogued_commands() -> None:
    start, stop = start_recipe(StartForm.TALKBACK), stop_recipe(StopForm.TALKBACK)
    assert (command_name(start.cmd), command_name(stop.cmd)) == ("START_TALKBACK", "STOP_TALKBACK")
    assert recipe_ids(start_recipe(StartForm.DOORBELL)) == "1700/1001"
    assert recipe_ids(stop) == "1006"


def test_skip_intercom_cmd_is_read_from_the_model_config() -> None:
    skipping = {c for c in talkback_products() if talkback_spec(c).skip_command}  # type: ignore[union-attr]
    assert skipping == {"T8420"}
    spec = talkback_spec("T8420")
    assert spec is not None
    talk = talkback_of(spec, _unit(country="DE"), ConnectType.SINGLE, over_webrtc=False)
    assert talk.skip_command
    assert talk.start is None
    assert talk.stop is None


@pytest.mark.parametrize(
    ("country", "offered"),
    [("DE", True), ("om", False), ("OMAN", False), (None, None)],
)
def test_the_start_actions_country_conditions(country: str | None, offered: bool | None) -> None:
    """The T8210 is offered outside OM, and in OM only below a thing SDK the app is past."""
    spec = talkback_spec("T8210")
    assert spec is not None
    talk = talkback_of(spec, _unit(country=country), ConnectType.HB3, over_webrtc=False)
    assert talk.offered is offered


def test_a_product_without_conditions_is_always_offered() -> None:
    spec = talkback_spec("T6310")
    assert spec is not None
    assert not spec.available
    talk = talkback_of(spec, _unit(country=None), ConnectType.HB3, over_webrtc=False)
    assert talk.offered is True


@pytest.mark.parametrize(
    ("code", "duplex", "codec"),
    [
        ("T8210", TalkbackDuplex.FULL, TalkbackCodec.AAC_LC),
        ("T8160", TalkbackDuplex.HALF, TalkbackCodec.AAC_LC),  # no audio-type default: 0
        ("T8420", TalkbackDuplex.HALF, TalkbackCodec.PCM),
        ("T7000", TalkbackDuplex.FULL, TalkbackCodec.AAC_LC),  # neither property: both 0
    ],
)
def test_duplex_and_codec(code: str, duplex: TalkbackDuplex, codec: TalkbackCodec) -> None:
    spec = talkback_spec(code)
    assert spec is not None
    unit = _unit(country="DE")
    assert duplex_of(spec, unit) is duplex
    assert codec_of(spec, unit) is codec


@pytest.mark.parametrize(
    ("serial", "firmware", "duplex"),
    [
        ("T8170P1000054321", "3.4.3.0", TalkbackDuplex.FULL),  # its __v1 variant reads 0
        ("T8170P1000054321", "3.4.2.9", TalkbackDuplex.HALF),
        ("T8170P2000054321", "3.4.3.0", TalkbackDuplex.HALF),  # index 6 '2': the base
        ("T8170P1000054321", None, None),  # unknown firmware decides
    ],
)
def test_a_duplex_variant(serial: str, firmware: str | None, duplex: TalkbackDuplex) -> None:
    spec = talkback_spec("T8170")
    assert spec is not None
    assert duplex_of(spec, _unit(serial=serial, firmware=firmware, country="DE")) is duplex


def _prop(
    identifier: str,
    default: str | None,
    *,
    available: tuple[tuple[Condition, ...], ...] = (),
    read: tuple[tuple[Condition, ...], ...] = (),
) -> TalkbackProperty:
    return TalkbackProperty(identifier=identifier, default=default, available=available, read=read)


COUNTRY_DE = ((Condition(kind="user_country", qualifier="RE", value="^DE$"),),)
NEVER = ((Condition(kind="device_version", qualifier=">", value="99.0.0.0"),),)


@pytest.mark.parametrize(
    ("entries", "country", "value"),
    [
        ((), "DE", 0),  # no property: 0
        ((_prop(DUPLEX_PROPERTY, "1"),), "DE", 1),
        ((_prop(DUPLEX_PROPERTY, None),), "DE", 0),  # no default: 0
        ((_prop(DUPLEX_PROPERTY, "x"),), "DE", 0),  # not a number: 0
        ((_prop(DUPLEX_PROPERTY, "1", available=COUNTRY_DE),), "DE", 1),
        ((_prop(DUPLEX_PROPERTY, "1", available=COUNTRY_DE),), "FR", 0),  # not available
        ((_prop(DUPLEX_PROPERTY, "1", available=COUNTRY_DE),), None, None),  # 1 or 0
        ((_prop(DUPLEX_PROPERTY, "0", available=COUNTRY_DE),), None, 0),  # 0 either way
        ((_prop(DUPLEX_PROPERTY, "1", read=NEVER),), "DE", 0),  # unreadable: 0
        ((_prop(DUPLEX_PROPERTY, "1", read=COUNTRY_DE),), None, None),
        # only a variant: the base is absent
        ((_prop(f"{DUPLEX_PROPERTY}__v1", "1"),), "DE", 0),
        # a variant available where the base is not still makes the property present
        (
            (
                _prop(DUPLEX_PROPERTY, "1", available=NEVER),
                _prop(f"{DUPLEX_PROPERTY}__v1", "0", available=COUNTRY_DE, read=COUNTRY_DE),
            ),
            "DE",
            0,
        ),
        (
            (
                _prop(DUPLEX_PROPERTY, "1"),
                _prop(f"{DUPLEX_PROPERTY}__v1", "0", read=COUNTRY_DE),
            ),
            None,
            None,
        ),
        # another property's entries are not read
        ((_prop(AUDIO_TYPE_PROPERTY, "2"),), "DE", 0),
    ],
)
def test_property_value(
    entries: tuple[TalkbackProperty, ...], country: str | None, value: int | None
) -> None:
    assert property_value(entries, DUPLEX_PROPERTY, _unit(country=country)) == value


def test_a_value_that_names_no_mode_or_codec_is_none() -> None:
    spec = talkback_spec("T8210")
    assert spec is not None
    odd = type(spec)(
        available=(),
        skip_command=False,
        duplex=(_prop(DUPLEX_PROPERTY, "7"),),
        audio_type=(_prop(AUDIO_TYPE_PROPERTY, "9"),),
        start=spec.start,
        stop=spec.stop,
    )
    unit = _unit(country="DE")
    assert duplex_of(odd, unit) is None
    assert codec_of(odd, unit) is None
    talk = talkback_of(odd, unit, ConnectType.HB3, over_webrtc=False)
    assert talk.format is None


@pytest.mark.parametrize(
    ("code", "over_webrtc", "route", "audio"),
    [
        ("T8210", False, TalkbackRoute.P2P, P2P_FORMAT),
        ("T8210", True, TalkbackRoute.WEBRTC, RTC_FORMAT),
        ("T8160", False, TalkbackRoute.P2P, P2P_HALF_FORMAT),  # half duplex, AAC-LC by default
        ("T8160", True, TalkbackRoute.WEBRTC, RTC_FORMAT),
        ("T8420", True, TalkbackRoute.WEBRTC, RTC_FORMAT),  # declares PCM, read over P2P only
    ],
)
def test_route_and_format(
    code: str, over_webrtc: bool, route: TalkbackRoute, audio: object
) -> None:
    spec = talkback_spec(code)
    assert spec is not None
    talk = talkback_of(spec, _unit(country="DE"), ConnectType.HB3, over_webrtc=over_webrtc)
    assert talk.route is route
    assert talk.connect is ConnectType.HB3
    assert talk.format is audio
    assert talk.start == start_recipe(spec.start[ConnectType.HB3])  # type: ignore[arg-type]
    assert talk.stop == stop_recipe(spec.stop[ConnectType.HB3])  # type: ignore[arg-type]


def test_every_product_gets_the_format_of_its_mode_and_declared_codec() -> None:
    """Over P2P: full duplex sends AAC-LC; half duplex sends its declared codec, which the
    library has a sender for only when it is AAC-LC (the T8420 declares PCM)."""
    half_lc: set[str] = set()
    for code in talkback_products():
        spec = talkback_spec(code)
        assert spec is not None
        unit = _unit(serial=f"{code[:5]}P1000054321", country="DE")
        talk = talkback_of(spec, unit, ConnectType.HB3, over_webrtc=False)
        if talk.duplex is TalkbackDuplex.FULL:
            assert talk.format is P2P_FORMAT, code
        elif talk.duplex is TalkbackDuplex.HALF and talk.codec is TalkbackCodec.AAC_LC:
            assert talk.format is P2P_HALF_FORMAT, code
            half_lc.add(code)
        else:
            assert talk.format is None, code
    assert {"T8160", "T8170E", "T8161", "T81A0"} <= half_lc  # T8161, T81A0: no audio type
    assert "T8420" not in half_lc


@pytest.mark.parametrize(
    ("serial", "firmware", "audio"),
    [
        ("T8170P1000054321", "3.4.2.9", P2P_HALF_FORMAT),
        ("T8170P1000054321", "3.4.3.0", P2P_FORMAT),
        ("T8170P2000054321", "3.4.3.0", P2P_HALF_FORMAT),
        ("T8170P1000054321", None, None),  # unknown firmware decides the mode
    ],
)
def test_a_duplex_variant_picks_its_format(
    serial: str, firmware: str | None, audio: object
) -> None:
    spec = talkback_spec("T8170")
    assert spec is not None
    unit = _unit(serial=serial, firmware=firmware, country="DE")
    assert talkback_of(spec, unit, ConnectType.HB3, over_webrtc=False).format is audio


def test_half_duplex_with_a_codec_the_client_cannot_tell_has_no_format() -> None:
    spec = talkback_spec("T8160")
    assert spec is not None
    unsure = type(spec)(
        available=spec.available,
        skip_command=spec.skip_command,
        duplex=spec.duplex,
        audio_type=(_prop(AUDIO_TYPE_PROPERTY, "2", available=COUNTRY_DE),),
        start=spec.start,
        stop=spec.stop,
    )
    talk = talkback_of(unsure, _unit(country=None), ConnectType.HB3, over_webrtc=False)
    assert (talk.duplex, talk.codec, talk.format) == (TalkbackDuplex.HALF, None, None)


@pytest.mark.parametrize(
    ("code", "push_to_talk", "limit"),
    [("T8210", False, None), ("T8160", True, HALF_DUPLEX_TALK_LIMIT)],
)
def test_push_to_talk_and_its_limit(code: str, push_to_talk: bool, limit: float | None) -> None:
    spec = talkback_spec(code)
    assert spec is not None
    talk = talkback_of(spec, _unit(country="DE"), ConnectType.HB3, over_webrtc=False)
    assert talk.push_to_talk is push_to_talk
    assert talk.talk_limit == limit


def test_an_unknown_mode_is_not_push_to_talk() -> None:
    spec = talkback_spec("T8170")
    assert spec is not None
    unit = _unit(serial="T8170P1000054321", firmware=None, country="DE")
    talk = talkback_of(spec, unit, ConnectType.HB3, over_webrtc=False)
    assert talk.duplex is None
    assert (talk.push_to_talk, talk.talk_limit) == (False, None)


def test_the_p2p_format() -> None:
    assert P2P_FORMAT.codec is TalkbackCodec.AAC_LC
    assert (P2P_FORMAT.sample_rate, P2P_FORMAT.channels, P2P_FORMAT.bitrate) == (16_000, 1, 32_000)
    assert (P2P_FORMAT.samples_per_frame, P2P_FORMAT.max_frame_bytes) == (1024, 640)
    # ADTS sync, MPEG-2 id, no CRC; LC profile, 16 kHz sampling index (8)
    assert P2P_FORMAT.adts_prefix == bytes([0xFF, 0xF9, (1 << 6) | (8 << 2)])
    assert P2P_FORMAT.min_frame_bytes == 1


def test_the_webrtc_format() -> None:
    """The P2P encoder settings, an MPEG-4 ADTS header, AAC's own bound on a mono frame."""
    assert RTC_FORMAT.adts_prefix == bytes([0xFF, 0xF1, (1 << 6) | (8 << 2)])
    assert RTC_FORMAT.max_frame_bytes == 6144 // 8 + 7
    assert (
        dataclasses.replace(RTC_FORMAT, adts_prefix=P2P_FORMAT.adts_prefix, max_frame_bytes=640)
        == P2P_FORMAT
    )


@pytest.mark.parametrize("over_webrtc", [False, True])
def test_each_route_supports_its_own_format_only(*, over_webrtc: bool) -> None:
    spec = talkback_spec("T8210")
    assert spec is not None
    talk = talkback_of(spec, _unit(country="DE"), ConnectType.HB3, over_webrtc=over_webrtc)
    assert talk.supported_p2p_format is (None if over_webrtc else P2P_FORMAT)
    assert talk.supported_rtc_format is (RTC_FORMAT if over_webrtc else None)
    refused = dataclasses.replace(talk, offered=False)
    assert (refused.supported_p2p_format, refused.supported_rtc_format) == (None, None)


def test_an_unknown_mode_has_no_webrtc_format() -> None:
    spec = talkback_spec("T8210")
    assert spec is not None
    odd = dataclasses.replace(spec, duplex=(_prop(DUPLEX_PROPERTY, "7"),))
    assert talkback_of(odd, _unit(country="DE"), ConnectType.HB3, over_webrtc=True).format is None


def test_the_skipped_command_is_sent_over_webrtc() -> None:
    spec = talkback_spec("T8420")
    assert spec is not None
    over_p2p = talkback_of(spec, _unit(country="DE"), ConnectType.HB4, over_webrtc=False)
    over_rtc = talkback_of(spec, _unit(country="DE"), ConnectType.HB4, over_webrtc=True)
    assert (over_p2p.skip_command, over_p2p.start, over_p2p.stop) == (True, None, None)
    assert not over_rtc.skip_command
    assert over_rtc.start == start_recipe(StartForm.TALKBACK)
    assert over_rtc.stop == stop_recipe(StopForm.TALKBACK)


@pytest.mark.parametrize(
    ("station", "firmware", "doorbell"),
    [
        ("T8030P0000000001", "3.7.4.3", RtcCommandRoute.LIVE_CALL),
        ("T8030P0000000001", "3.7.4.2", RtcCommandRoute.DATA_CALL),
        ("T9000P0000000001", "9.9.9.9", RtcCommandRoute.DATA_CALL),
    ],
)
def test_the_call_of_each_talkback_command(
    station: str, firmware: str, doorbell: RtcCommandRoute
) -> None:
    """A bare 1005 or 1006 rides the data call; the 1700 forms where the station takes live
    commands."""
    calls = [
        talk_call(recipe, station, firmware)
        for recipe in (*map(start_recipe, StartForm), *map(stop_recipe, StopForm))
    ]
    data = RtcCommandRoute.DATA_CALL
    assert calls == [data, data, doorbell, data, doorbell]


def test_the_half_duplex_format_differs_only_in_its_smallest_frame() -> None:
    assert P2P_HALF_FORMAT.min_frame_bytes == 11
    assert dataclasses.replace(P2P_HALF_FORMAT, min_frame_bytes=1) == P2P_FORMAT


def test_the_half_duplex_talk_limit_is_the_apps_minute() -> None:
    assert HALF_DUPLEX_TALK_LIMIT == 60.0


def test_an_unlisted_product_has_no_talkback() -> None:
    assert talkback_spec("T8030") is None
    assert talkback_spec(None) is None
    assert "T8210" in talkback_products()
    assert talkback.app_version()


@pytest.mark.needs_node
@pytest.mark.skipif(not CACHE.is_dir(), reason="needs the private thing-model cache")
def test_the_table_is_what_the_generator_writes() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_talkback.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr
