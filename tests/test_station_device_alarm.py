"""A device's own siren and light (Station.async_trigger_device_alarm) against the fake station."""

from __future__ import annotations

import asyncio
import dataclasses
import logging
from collections.abc import AsyncIterator, Callable, Sequence
from types import MappingProxyType
from typing import Any

import pytest

from eufy_home_security import station as station_module
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices import device_alarm
from eufy_home_security.devices.device_alarm import DeviceAlarm
from eufy_home_security.devices.model_settings import product_code_of
from eufy_home_security.devices.recipes import ConnectType
from eufy_home_security.devices.support import Evidence, Support
from eufy_home_security.events import AlarmChanged, DeviceAlarmChanged, Event, EventSource
from eufy_home_security.exceptions import (
    AccountRejectedError,
    CommandNotAppliedError,
    CommandRejectedError,
    DeviceBusyError,
    DeviceTimeoutError,
    StationUnreachableError,
    UnsupportedError,
)
from eufy_home_security.p2p import session as session_module
from eufy_home_security.p2p.session import (
    STATION_HEADER_CHANNEL,
    CommandOutcome,
    P2PCredentials,
    StationSession,
)
from eufy_home_security.p2p.xzyh import FrameType
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import RULE_SIREN_TYPE, FakeStation, request_params

HB3 = CloudDevice(
    device_sn=SYNTHETIC.station_sn,
    device_type=18,
    name="Home Base",
    p2p_did=SYNTHETIC.did,
    main_sw_version="3.8.7.4",
)
CHANNEL = 3
CAMERA = CloudDevice(
    device_sn=SYNTHETIC.camera_sn,
    device_type=19,
    name="Front",
    station_sn=SYNTHETIC.station_sn,
    channel=CHANNEL,
)


def _camera(pn: str) -> CloudDevice:
    return dataclasses.replace(CAMERA, raw={"device_new_pn": pn})


@pytest.fixture
async def fake() -> AsyncIterator[FakeStation]:
    station = FakeStation()
    station.siren_frames = True  # a HomeBase 3 answers 1202 with the siren frame only
    await station.start()
    yield station
    station.stop()


def _station(
    fake: FakeStation, cameras: Sequence[CloudDevice] = (CAMERA,), hub: CloudDevice = HB3
) -> Station:
    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(hub.device_sn, credentials, host="127.0.0.1", port=fake.discovery_port)
    return Station(hub, session, sub_devices=cameras)


@pytest.fixture
async def station(fake: FakeStation) -> AsyncIterator[Station]:
    st = _station(fake)
    yield st
    await st.async_close()


def _sent(fake: FakeStation, cmd: int) -> list[dict[str, Any]]:
    """Every ``cmd`` body the fake received, the request's ``transaction`` checked inside
    the payload and dropped."""
    bodies = [obj for obj in fake.received if obj.get("cmd") == cmd]
    for obj in bodies:
        assert list(obj) == ["account_id", "cmd", "mChannel", "mValue3", "payload"]
        assert list(obj["payload"])[-1] == "transaction"
        assert obj["payload"]["transaction"].isdigit()
    return [{**obj, "payload": request_params(obj)} for obj in bodies]


def _siren(seconds: int, kind: int = 10) -> dict[str, Any]:
    return {
        "account_id": SYNTHETIC.account_id,
        "cmd": 1202,
        "mChannel": CHANNEL,
        "mValue3": 0,
        "payload": {"channel": CHANNEL, "type": kind, "time_out": seconds, "user_name": "user"},
    }


async def test_the_camera_siren_is_sent_as_its_handler_does_and_confirmed_by_its_frame(
    station: Station, fake: FakeStation
) -> None:
    """A T8160 behind a HomeBase 3: SET_DEVS_TONE_FILE on its channel, 30 s then 0; the
    station sends no result, the device-siren frame on that channel confirms each."""
    session = station.session
    assert station.device_alarms(CAMERA.device_sn) == (
        DeviceAlarm.SOUND,
        DeviceAlarm.SOUND_AND_LIGHT,
    )
    assert station.device_alarm_default(CAMERA.device_sn) is DeviceAlarm.SOUND
    assert await station.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.APPLIED
    assert await station.async_stop_device_alarm(CAMERA.device_sn) is CommandOutcome.APPLIED
    assert _sent(fake, 1202) == [_siren(30), _siren(0)]
    assert fake.received_header_channels == [CHANNEL, CHANNEL]
    assert session.params[(CHANNEL, 1202)] == "0"
    assert not session._siren_waiters
    assert not session._op_lock.locked()


async def test_an_acknowledged_siren_without_its_frame_is_not_success(
    station: Station, fake: FakeStation
) -> None:
    fake.siren_frames = False
    async with asyncio.timeout(3):  # the default timeout would wait longer
        with pytest.raises(CommandNotAppliedError):
            await station.async_trigger_device_alarm(CAMERA.device_sn, timeout=0.5)
        with pytest.raises(CommandNotAppliedError):
            await station.async_stop_device_alarm(CAMERA.device_sn, timeout=0.5)
    assert not station.session._siren_waiters


async def test_a_siren_frame_of_another_channel_confirms_nothing(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    send = fake.send_alarm_frame

    def elsewhere(ftype: int, *values: int, channel: int, cipher: int) -> None:
        send(ftype, *values, channel=channel + 1, cipher=cipher)

    monkeypatch.setattr(fake, "send_alarm_frame", elsewhere)
    with pytest.raises(CommandNotAppliedError):
        await station.async_trigger_device_alarm(CAMERA.device_sn, timeout=0.5)


@pytest.mark.parametrize("stop", [0, 1, 16])
async def test_a_siren_frame_in_the_other_state_confirms_nothing(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch, stop: int
) -> None:
    """A trigger answered by an off frame: ``[0, 0]`` (an arm sends it on every channel),
    or a stop code."""
    send = fake.send_alarm_frame

    def off(ftype: int, *values: int, channel: int, cipher: int) -> None:
        send(ftype, stop, 0, channel=channel, cipher=cipher)

    monkeypatch.setattr(fake, "send_alarm_frame", off)
    with pytest.raises(CommandNotAppliedError):
        await station.async_trigger_device_alarm(CAMERA.device_sn, timeout=0.5)


def _answer_with(fake: FakeStation, monkeypatch: pytest.MonkeyPatch, *values: int) -> None:
    """The fake answers each device alarm request with a siren frame of ``values``."""
    send = fake.send_alarm_frame

    def answer(ftype: int, *_: int, channel: int, cipher: int) -> None:
        send(ftype, *values, channel=channel, cipher=cipher)

    monkeypatch.setattr(fake, "send_alarm_frame", answer)


@pytest.mark.parametrize(("trigger", "values"), [(True, (10, 0)), (False, (16, 5))])
async def test_a_siren_frame_that_sets_no_state_confirms_nothing(
    station: Station,
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    trigger: bool,
    values: tuple[int, int],
) -> None:
    """A trigger answered by an on type without time left, a stop by an off type with
    time left: neither frame sets a state, so neither confirms."""
    _answer_with(fake, monkeypatch, *values)
    call = station.async_trigger_device_alarm if trigger else station.async_stop_device_alarm
    with pytest.raises(CommandNotAppliedError):
        await call(CAMERA.device_sn, timeout=0.5)


async def test_a_sensor_start_is_confirmed_by_its_frames_type(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On a channel read by type the start's confirmation follows the state's rule: a
    T870G answered only by ``[10, 0]`` is applied, reads on, and one on event says so."""
    _answer_with(fake, monkeypatch, 10, 0)
    station = _station(fake, [_camera("T870G")])
    events = _changes(station)
    try:
        async with asyncio.timeout(3):
            outcome = await station.async_trigger_device_alarm(CAMERA.device_sn, timeout=0.5)
        assert outcome is CommandOutcome.APPLIED
        assert station.device_alarm_on(CAMERA.device_sn) is True
        assert not station.session._siren_waiters
    finally:
        await station.async_close()
    assert _alarm_changes(events) == [(CAMERA.device_sn, True, DeviceAlarm.SOUND, 10)]


async def test_a_sensor_stop_is_confirmed_by_its_frames_type(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stop's mirror: an off type with time left (``[16, 5]``) confirms the stop of a
    T870G, which then reads off."""
    station = _station(fake, [_camera("T870G")])
    try:
        await _frames(station, fake, (SIREN, 10, 0, CHANNEL))
        assert station.device_alarm_on(CAMERA.device_sn) is True
        _answer_with(fake, monkeypatch, 16, 5)
        async with asyncio.timeout(3):
            outcome = await station.async_stop_device_alarm(CAMERA.device_sn, timeout=0.5)
        assert outcome is CommandOutcome.APPLIED
        assert station.device_alarm_on(CAMERA.device_sn) is False
    finally:
        await station.async_close()


async def test_an_on_frame_never_confirms_a_sensor_stop(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Read by type, a stop answered only by an on frame (``[10, 0]``) is not applied, and
    the T870G stays on."""
    station = _station(fake, [_camera("T870G")])
    try:
        await _frames(station, fake, (SIREN, 10, 0, CHANNEL))
        _answer_with(fake, monkeypatch, 10, 0)
        async with asyncio.timeout(3):
            with pytest.raises(CommandNotAppliedError):
                await station.async_stop_device_alarm(CAMERA.device_sn, timeout=0.5)
        assert station.device_alarm_on(CAMERA.device_sn) is True
        assert not station.session._siren_waiters
    finally:
        await station.async_close()


@pytest.mark.parametrize(
    ("code", "kind"), [(-1, CommandRejectedError), (-104, AccountRejectedError)]
)
async def test_a_refused_siren_raises_the_stations_code(
    station: Station, fake: FakeStation, code: int, kind: type[CommandRejectedError]
) -> None:
    fake.reply_to_settings = True
    fake.reply_codes[1202] = code
    with pytest.raises(CommandRejectedError) as err:
        await station.async_trigger_device_alarm(CAMERA.device_sn)
    assert type(err.value) is kind
    assert (err.value.command, err.value.code) == (1202, code)


async def test_a_choice_the_app_does_not_offer_there_is_refused_unsent(
    station: Station, fake: FakeStation
) -> None:
    """A T8160 behind a HomeBase 3 offers no light-only alarm (the app reads its
    ``set_alarm_type__v1`` there)."""
    with pytest.raises(UnsupportedError, match="LIGHT"):
        await station.async_trigger_device_alarm(CAMERA.device_sn, DeviceAlarm.LIGHT)
    assert fake.received == []


@pytest.mark.parametrize("alarm", [3, 5])
async def test_an_int_that_is_no_offered_choice_is_refused_unsent(
    station: Station, fake: FakeStation, alarm: int
) -> None:
    with pytest.raises(UnsupportedError, match=f"no {alarm} alarm"):
        await station.async_trigger_device_alarm(CAMERA.device_sn, alarm)
    with pytest.raises(UnsupportedError, match=f"no {alarm} alarm"):
        await station.async_stop_device_alarm(CAMERA.device_sn, alarm)
    assert fake.received == []


async def test_a_serial_not_paired_here_has_no_alarm_and_is_refused_unsent(
    station: Station, fake: FakeStation
) -> None:
    """A serial of a model with an alarm, neither the station nor one of its devices."""
    stranger = SYNTHETIC.camera_sn[:-1] + "9"
    assert stranger != CAMERA.device_sn
    assert station.device_alarms(stranger) == ()
    assert station.device_alarm_default(stranger) is None
    with pytest.raises(UnsupportedError, match="not paired"):
        await station.async_trigger_device_alarm(stranger)
    assert fake.received == []


def _without_alarm(monkeypatch: pytest.MonkeyPatch, code: str) -> None:
    """The device-alarm table as if the app offered ``code`` no alarm."""
    table = {k: v for k, v in device_alarm._TABLE.items() if k != code}
    monkeypatch.setattr(device_alarm, "_TABLE", MappingProxyType(table))


async def test_a_model_the_app_offers_no_alarm_is_refused_unsent(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    _without_alarm(monkeypatch, "T8210")
    station = _station(fake, [_camera("T8210")])
    try:
        assert station.device_alarms(CAMERA.device_sn) == ()
        assert station.device_alarm_default(CAMERA.device_sn) is None
        with pytest.raises(UnsupportedError, match="no alarm"):
            await station.async_trigger_device_alarm(CAMERA.device_sn)
        with pytest.raises(UnsupportedError, match="no alarm"):
            await station.async_stop_device_alarm(CAMERA.device_sn)
    finally:
        await station.async_close()
    assert fake.received == []


async def test_the_default_choice_is_the_one_the_app_preselects(fake: FakeStation) -> None:
    """A T8162 behind a HomeBase 3 preselects light only: type 22."""
    station = _station(fake, [_camera("T8162")])
    try:
        assert station.device_alarm_default(CAMERA.device_sn) is DeviceAlarm.LIGHT
        await station.async_trigger_device_alarm(CAMERA.device_sn)
    finally:
        await station.async_close()
    assert _sent(fake, 1202) == [_siren(30, 22)]


@pytest.mark.parametrize(
    ("pn", "alarm_test"),
    [
        ("T8970", True),
        ("T90R0", True),
        ("T8920", True),
        ("T90G0", True),
        ("T90S0", True),
        ("T870G", False),
        ("T8160", False),
    ],
)
async def test_whether_a_devices_alarm_is_the_accessorys_alarm_test(
    fake: FakeStation, pn: str, alarm_test: bool
) -> None:
    """The siren and sensor accessories run the alarm test; the T870G, filed as a sensor,
    offers a camera's alarm (sound, light, both); a camera too."""
    station = _station(fake, [_camera(pn)])
    try:
        assert station.device_alarms(CAMERA.device_sn)
        assert station.device_alarm_test(CAMERA.device_sn) is alarm_test
    finally:
        await station.async_close()


async def test_every_product_with_an_alarm_test_in_the_data_answers_it(
    fake: FakeStation,
) -> None:
    """Over the whole generated table behind a HomeBase 3: the answer is the data's."""
    tested = sorted(
        pn
        for pn, by_connect in device_alarm._TABLE.items()
        if ConnectType.HB3 in by_connect and by_connect[ConnectType.HB3].alarm_test
    )
    assert tested == ["T8920", "T8970", "T90G0", "T90R0", "T90S0"]
    for pn, by_connect in device_alarm._TABLE.items():
        if ConnectType.HB3 not in by_connect:
            continue
        station = _station(fake, [_camera(pn)])
        try:
            assert station.device_alarm_test(CAMERA.device_sn) is (pn in tested), pn
        finally:
            await station.async_close()


async def test_a_device_without_an_alarm_test_answers_false(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No alarm offered, a serial not paired here (of a model that runs the alarm test),
    the HomeBase's own serial (its station siren): no alarm test."""
    _without_alarm(monkeypatch, "T8970")
    station = _station(fake, [_camera("T8970")])
    stranger = "T8920" + SYNTHETIC.camera_sn[5:]
    stranger_alarms = device_alarm.device_alarms(product_code_of(None, stranger), ConnectType.HB3)
    assert stranger_alarms is not None
    assert stranger_alarms.alarm_test
    try:
        assert station.device_alarms(CAMERA.device_sn) == ()
        assert station.device_alarm_test(CAMERA.device_sn) is False
        assert station.device_alarm_test(stranger) is False
        assert station.device_alarms(HB3.device_sn)
        assert station.device_alarm_test(HB3.device_sn) is False
    finally:
        await station.async_close()


async def test_the_alarm_test_follows_the_product_and_connect_type_the_station_resolves(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cloud's product code wins over the serial's model, and the station's connect
    type picks the entry: a product that runs the alarm test behind a HomeBase 2 and on
    its own offers a camera's alarm, no test, behind a HomeBase 3."""

    def alarms(start: int, stop: int) -> device_alarm.DeviceAlarms:
        return device_alarm._alarms({"default": 0, "choices": {0: ((start, {}), (stop, {}))}})

    test, camera = alarms(1826, 1871), alarms(1202, 1202)
    table = {
        "T9ZZ7": {ConnectType.HB3: test},
        "T9ZZ8": {ConnectType.HB2: test, ConnectType.SINGLE: test, ConnectType.HB3: camera},
    }
    monkeypatch.setattr(device_alarm, "_TABLE", MappingProxyType(table))
    hb2 = dataclasses.replace(HB3, device_sn=SYNTHETIC.homebase2_station_sn, device_type=0)
    behind_hb2 = dataclasses.replace(_camera("T9ZZ8"), station_sn=hb2.device_sn)
    alone = dataclasses.replace(
        HB3, device_sn=CAMERA.device_sn, station_sn=CAMERA.device_sn, raw=behind_hb2.raw
    )
    stations = {
        "tested": _station(fake, [_camera("T9ZZ7")]),
        "hb3": _station(fake, [_camera("T9ZZ8")]),
        "hb2": _station(fake, [behind_hb2], hub=hb2),
        "single": _station(fake, [], hub=alone),
    }
    try:
        assert stations["single"].is_standalone
        assert stations["tested"].device_alarm_test(CAMERA.device_sn) is True
        assert stations["hb3"].device_alarms(CAMERA.device_sn)
        assert stations["hb3"].device_alarm_test(CAMERA.device_sn) is False
        assert stations["hb2"].device_alarm_test(CAMERA.device_sn) is True
        assert stations["single"].device_alarm_test(CAMERA.device_sn) is True
    finally:
        for station in stations.values():
            await station.async_close()


def _only_product(
    monkeypatch: pytest.MonkeyPatch, start: tuple[int, int], stop: tuple[int, int]
) -> None:
    """Make T9ZZ9 behind a HomeBase 3 the only product with an alarm: one choice whose
    start and stop requests are ``(command, type)``."""

    def req(command_type: tuple[int, int], seconds: int) -> tuple[int, dict[str, Any]]:
        command, kind = command_type
        params = {"channel": "$channel", "type": kind, "time_out": seconds}
        return command, params | {"user_name": "$user_name"}

    raw = {"default": 0, "choices": {0: (req(start, 30), req(stop, 0))}}
    table = {"T9ZZ9": {ConnectType.HB3: device_alarm._alarms(raw)}}
    monkeypatch.setattr(device_alarm, "_TABLE", table)


async def test_a_product_named_nowhere_in_code_takes_its_alarm_from_the_data(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    _only_product(monkeypatch, (1202, 4), (1202, 0))
    station = _station(fake, [_camera("T9ZZ9")])
    try:
        assert station.device_alarms(CAMERA.device_sn) == (DeviceAlarm.SOUND,)
        await station.async_trigger_device_alarm(CAMERA.device_sn)
        await station.async_stop_device_alarm(CAMERA.device_sn)
    finally:
        await station.async_close()
    assert _sent(fake, 1202) == [_siren(30, 4), _siren(0, 0)]


async def test_each_request_is_confirmed_by_the_frame_of_its_own_command(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A start with SET_TONE_FILE on the device's channel is confirmed by the alarm-tone
    frame (sent on 255), its stop with SET_DEVS_TONE_FILE by the siren frame."""
    _only_product(monkeypatch, (1201, 10), (1202, 10))
    fake.tone_frames = True
    station = _station(fake, [_camera("T9ZZ9")])
    try:
        assert await station.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.APPLIED
        assert await station.async_stop_device_alarm(CAMERA.device_sn) is CommandOutcome.APPLIED
        assert not station.session._tone_waiters
        assert not station.session._siren_waiters
    finally:
        await station.async_close()
    assert [obj["cmd"] for obj in fake.received] == [1201, 1202]
    assert fake.received_header_channels == [CHANNEL, CHANNEL]


async def test_a_tone_request_without_its_alarm_tone_frame_is_not_success(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A SET_TONE_FILE start is not confirmed by a siren frame on the device's channel."""
    _only_product(monkeypatch, (1201, 10), (1202, 10))
    send = fake.send_alarm_frame

    def siren_instead(ftype: int, *values: int, channel: int, cipher: int) -> None:
        send(FrameType.SIREN_NOTIFY, 10, 30, channel=CHANNEL, cipher=cipher)

    monkeypatch.setattr(fake, "send_alarm_frame", siren_instead)
    fake.tone_frames = True
    station = _station(fake, [_camera("T9ZZ9")])
    try:
        with pytest.raises(CommandNotAppliedError):
            await station.async_trigger_device_alarm(CAMERA.device_sn, timeout=0.5)
    finally:
        await station.async_close()


async def test_the_station_itself_sounds_through_its_own_handlers_request(
    station: Station, fake: FakeStation
) -> None:
    """The HomeBase's own entry: SET_TONE_FILE on channel 0, confirmed by its alarm-tone
    frame, as :meth:`Station.async_trigger_alarm`."""
    fake.tone_frames = True
    assert DeviceAlarm.SOUND in station.device_alarms(HB3.device_sn)
    await station.async_trigger_device_alarm(HB3.device_sn, DeviceAlarm.SOUND)
    await station.async_stop_device_alarm(HB3.device_sn, DeviceAlarm.SOUND)
    payloads = [obj["payload"] for obj in _sent(fake, 1201)]
    assert payloads == [{"time_out": 30, "user_name": "user"}, {"time_out": 0, "user_name": "user"}]
    assert [obj["mChannel"] for obj in _sent(fake, 1201)] == [0, 0]
    assert fake.received_header_channels == [0, 0]
    assert not station.session._tone_waiters


async def test_the_stations_own_alarm_is_refused_where_its_siren_is(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The HomeBase's own serial is its station siren: refused like async_trigger_alarm."""
    unknown = Evidence(Support.UNKNOWN, "no siren here")
    monkeypatch.setattr(Station, "config_support", lambda self, feature: unknown)
    assert DeviceAlarm.SOUND in station.device_alarms(HB3.device_sn)
    with pytest.raises(UnsupportedError, match="no siren here"):
        await station.async_trigger_device_alarm(HB3.device_sn)
    with pytest.raises(UnsupportedError, match="no siren here"):
        await station.async_stop_device_alarm(HB3.device_sn)
    assert fake.received == []


# ── siren accessories: the alarm test (1826) and its stop ─────────────────────


def _accessory_bodies(fake: FakeStation, cmd: int) -> list[dict[str, Any]]:
    """The raw bodies of ``cmd`` the station received, ``transaction`` checked and dropped
    from the payload."""
    bodies = [obj for obj in fake.received if obj.get("cmd") == cmd]
    for obj in bodies:
        assert list(obj) == ["account_id", "cmd", "mChannel", "mValue3", "payload"]
        assert obj["payload"].pop("transaction").isdigit()
    return bodies


def _accessory_alarm(cmd: int) -> dict[str, Any]:
    return {
        "account_id": SYNTHETIC.account_id,
        "cmd": cmd,
        "mChannel": CHANNEL,
        "mValue3": 0,
        "payload": {},
    }


@pytest.fixture
def short_receipt_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """An acknowledged request waits 0.5 s for its receipt."""
    monkeypatch.setattr(session_module, "COMMAND_RECEIPT_TIMEOUT", 0.5)


@pytest.fixture
async def siren(fake: FakeStation) -> AsyncIterator[Station]:
    """A T8970 siren behind the HomeBase 3, on :data:`CHANNEL`."""
    st = _station(fake, [_camera("T8970")])
    yield st
    await st.async_close()


async def test_a_siren_accessory_sends_its_alarm_test_and_its_manual_stop(
    siren: Station, fake: FakeStation
) -> None:
    """1826 to start, 1871 to stop, each in a 1350 frame on the siren's channel (header and
    ``mChannel``) with the app's body: the handler's empty params plus ``transaction`` as the
    payload, none on the command object. The station's receipt is the app's result: ``DELIVERED`` at
    once, the state on from the start's receipt to the stop's."""
    events = _changes(siren)
    assert siren.device_alarms(CAMERA.device_sn) == (DeviceAlarm.SOUND,)
    async with asyncio.timeout(1):  # the receipt ends the wait
        outcome = await siren.async_trigger_device_alarm(CAMERA.device_sn)
    assert outcome is CommandOutcome.DELIVERED
    assert siren.device_alarm_on(CAMERA.device_sn) is True
    async with asyncio.timeout(1):
        outcome = await siren.async_stop_device_alarm(CAMERA.device_sn)
    assert outcome is CommandOutcome.DELIVERED
    assert siren.device_alarm_on(CAMERA.device_sn) is False
    assert _accessory_bodies(fake, 1826) == [_accessory_alarm(1826)]
    assert _accessory_bodies(fake, 1871) == [_accessory_alarm(1871)]
    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]
    assert fake.received_header_channels == [CHANNEL, CHANNEL]
    assert _alarm_changes(events) == [
        (CAMERA.device_sn, True, None, None),
        (CAMERA.device_sn, False, None, None),
    ]
    assert _alarm_tests(events) == [True, True]
    assert not siren._alarms.siren_expiry
    assert not siren.session._siren_waiters


async def test_a_sensor_whose_stop_is_its_own_command_takes_the_same_form(
    fake: FakeStation,
) -> None:
    """A T90G0 (alarm test 1826, stop 61017): the class is read from the data, not the
    model."""
    st = _station(fake, [_camera("T90G0")])
    try:
        assert await st.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
        assert await st.async_stop_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    finally:
        await st.async_close()
    assert _accessory_bodies(fake, 1826) == [_accessory_alarm(1826)]
    assert _accessory_bodies(fake, 61017) == [_accessory_alarm(61017)]


async def test_a_camera_siren_carries_the_transaction_in_its_payload(
    station: Station, fake: FakeStation
) -> None:
    """A camera's siren takes the same body as an accessory's alarm test: the handler's params, then
    ``transaction`` as the payload's last member, none on the command object."""
    await station.async_trigger_device_alarm(CAMERA.device_sn)
    (obj,) = [o for o in fake.received if o.get("cmd") == 1202]
    assert list(obj) == ["account_id", "cmd", "mChannel", "mValue3", "payload"]
    assert list(obj["payload"])[-1] == "transaction"
    assert obj["payload"]["transaction"].isdigit()


@pytest.mark.usefixtures("short_receipt_wait")
async def test_an_accessory_alarm_without_its_receipt_is_not_success(
    siren: Station, fake: FakeStation
) -> None:
    """Only the transport ACK, no receipt: ``CommandNotAppliedError`` for start and stop,
    and the state unchanged."""
    fake.unanswered_commands = {1826, 1871}
    async with asyncio.timeout(3):
        with pytest.raises(CommandNotAppliedError, match="1826 acknowledged without the"):
            await siren.async_trigger_device_alarm(CAMERA.device_sn, timeout=0.5)
        with pytest.raises(CommandNotAppliedError, match="1871"):
            await siren.async_stop_device_alarm(CAMERA.device_sn, timeout=0.5)
    assert siren.device_alarm_on(CAMERA.device_sn) is None
    assert not siren.session._siren_waiters


async def test_a_refused_accessory_alarm_raises_the_stations_code(
    siren: Station, fake: FakeStation
) -> None:
    fake.refused_commands[1826] = -1
    with pytest.raises(CommandRejectedError) as err:
        await siren.async_trigger_device_alarm(CAMERA.device_sn)
    assert (err.value.command, err.value.code) == (1826, -1)
    assert siren.device_alarm_on(CAMERA.device_sn) is None


@pytest.mark.usefixtures("short_receipt_wait")
async def test_a_receipt_for_another_channel_does_not_end_an_accessory_alarm(
    siren: Station, fake: FakeStation
) -> None:
    """The only receipt names the station's channel (a still fetch's, say), not the
    siren's: the acknowledged test raises as one without its receipt, the state unset."""
    fake.receipt_channel = STATION_HEADER_CHANNEL
    async with asyncio.timeout(3):
        with pytest.raises(CommandNotAppliedError, match="1826 acknowledged without the"):
            await siren.async_trigger_device_alarm(CAMERA.device_sn, timeout=0.5)
    assert siren.device_alarm_on(CAMERA.device_sn) is None
    assert not siren._alarms.alarm_tests


@pytest.mark.parametrize(("stray", "own"), [(0, 0), (0, -1), (-1, 0)])
async def test_only_the_receipt_naming_the_accessorys_channel_decides(
    siren: Station, fake: FakeStation, stray: int, own: int
) -> None:
    """A receipt for the station's channel arriving first is left alone, whatever its
    code; the one naming the siren's channel decides: 0 ``DELIVERED`` with the state
    on, else rejected with its code."""
    fake.unanswered_commands = {1826}

    def receipts() -> None:
        fake.send_receipt(FrameType.CMD_TRANSFER, stray, dev_type=STATION_HEADER_CHANNEL)
        fake.send_receipt(FrameType.CMD_TRANSFER, own, dev_type=CHANNEL)

    answer = asyncio.create_task(_answer_unreceipted(fake, receipts))
    async with asyncio.timeout(3):
        if own:
            with pytest.raises(CommandRejectedError) as err:
                await siren.async_trigger_device_alarm(CAMERA.device_sn, timeout=2)
            assert (err.value.command, err.value.code) == (1826, own)
        else:
            outcome = await siren.async_trigger_device_alarm(CAMERA.device_sn, timeout=2)
            assert outcome is CommandOutcome.DELIVERED
        await answer
    assert siren.device_alarm_on(CAMERA.device_sn) is (True if own == 0 else None)


@pytest.mark.usefixtures("short_receipt_wait")
async def test_a_receipt_for_another_channel_does_not_cut_the_wait_for_the_own_one(
    siren: Station, fake: FakeStation
) -> None:
    """A receipt for the station's channel at once and the siren's own receipt only after
    the request's timeout: the request still waits for its own and is ``DELIVERED``."""
    fake.unanswered_commands = {1826}

    def receipts() -> None:
        fake.send_receipt(FrameType.CMD_TRANSFER, 0, dev_type=STATION_HEADER_CHANNEL)
        fake.send_receipt(FrameType.CMD_TRANSFER, 0, dev_type=CHANNEL, delay=0.3)

    answer = asyncio.create_task(_answer_unreceipted(fake, receipts))
    async with asyncio.timeout(3):
        outcome = await siren.async_trigger_device_alarm(CAMERA.device_sn, timeout=0.1)
        await answer
    assert outcome is CommandOutcome.DELIVERED
    assert siren.device_alarm_on(CAMERA.device_sn) is True


async def test_another_commands_receipt_counts_whatever_channel_it_names(
    station: Station, fake: FakeStation
) -> None:
    """A camera's siren (1202) refused by a receipt naming another channel still raises
    its code: only an accessory's alarm test binds its receipt to its channel."""
    fake.receipt_channel = STATION_HEADER_CHANNEL
    fake.refused_commands[1202] = -1
    async with asyncio.timeout(3):
        with pytest.raises(CommandRejectedError) as err:
            await station.async_trigger_device_alarm(CAMERA.device_sn, timeout=0.5)
    assert (err.value.command, err.value.code) == (1202, -1)


async def _answer_unreceipted(fake: FakeStation, answer: Callable[[], None]) -> None:
    """Call ``answer`` once the next request arrived (sent without a receipt)."""
    sent = len(fake.received)
    while len(fake.received) == sent:
        await asyncio.sleep(0.01)
    answer()


@pytest.mark.parametrize("start", [True, False])
async def test_a_reply_before_the_receipt_applies_the_accessory_alarm(
    siren: Station, fake: FakeStation, start: bool
) -> None:
    """A 0x0547 reply before the receipt: ``APPLIED``, and the test's state as the
    receipt would set it (a start on with its expiry, a stop off)."""
    if not start:
        assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    events = _changes(siren)
    command = 1826 if start else 1871
    fake.unanswered_commands = {command}
    reply = asyncio.create_task(
        _answer_unreceipted(
            fake, lambda: fake.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": command, "code": 0})
        )
    )
    alarm = siren.async_trigger_device_alarm if start else siren.async_stop_device_alarm
    async with asyncio.timeout(3):
        outcome = await alarm(CAMERA.device_sn, timeout=2)
        await reply
    assert outcome is CommandOutcome.APPLIED
    assert siren.device_alarm_on(CAMERA.device_sn) is start
    assert (CHANNEL in siren._alarms.alarm_tests) is start
    if start:
        due = siren._alarms.siren_expiry[CHANNEL].when() - asyncio.get_running_loop().time()
        assert station_module.ALARM_TEST_EXPIRY_S - 1 < due <= station_module.ALARM_TEST_EXPIRY_S
    else:
        assert not siren._alarms.siren_expiry
    assert _alarm_changes(events) == [(CAMERA.device_sn, start, None, None)]
    assert _alarm_tests(events) == [True]


async def test_a_camera_sirens_reply_sets_no_alarm_test_state(
    station: Station, fake: FakeStation
) -> None:
    """A camera's 1202 answered by its 0x0547 reply: ``APPLIED``, the state left to the
    siren frames."""
    events = _changes(station)
    fake.unanswered_commands = {1202}
    reply = asyncio.create_task(
        _answer_unreceipted(
            fake, lambda: fake.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 1202, "code": 0})
        )
    )
    async with asyncio.timeout(3):
        outcome = await station.async_trigger_device_alarm(CAMERA.device_sn, timeout=2)
        await reply
    assert outcome is CommandOutcome.APPLIED
    assert station.device_alarm_on(CAMERA.device_sn) is None
    assert not station._alarms.siren_expiry
    assert _alarm_changes(events) == []


async def test_the_siren_frame_before_the_receipt_applies_the_accessory_alarm(
    siren: Station, fake: FakeStation
) -> None:
    """The device-siren frame on the siren's channel showing it on: ``APPLIED``, the
    state and its expiry the frame's."""
    fake.unanswered_commands = {1826}
    frame = asyncio.create_task(
        _answer_unreceipted(
            fake,
            lambda: fake.send_alarm_frame(SIREN, 10, 30, channel=CHANNEL, cipher=fake.state_cipher),
        )
    )
    async with asyncio.timeout(3):
        outcome = await siren.async_trigger_device_alarm(CAMERA.device_sn, timeout=2)
        await frame
    assert outcome is CommandOutcome.APPLIED
    assert siren.device_alarm_on(CAMERA.device_sn) is True


@pytest.mark.usefixtures("short_receipt_wait")
async def test_an_alarm_tone_frame_does_not_confirm_the_accessory_alarm(
    siren: Station, fake: FakeStation
) -> None:
    fake.unanswered_commands = {1826}
    tone = asyncio.create_task(
        _answer_unreceipted(
            fake,
            lambda: fake.send_alarm_frame(TONE, 3, 30, channel=CHANNEL, cipher=fake.state_cipher),
        )
    )
    async with asyncio.timeout(3):
        with pytest.raises(CommandNotAppliedError):
            await siren.async_trigger_device_alarm(CAMERA.device_sn, timeout=0.5)
        await tone


async def test_the_stations_off_frame_ends_the_alarm_test(
    siren: Station, fake: FakeStation
) -> None:
    """The off frame ``(0, 0)`` on the siren's channel after the start: the test ended,
    announced as the device's alarm off, its expiry cancelled."""
    events = _changes(siren)
    assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    due = siren._alarms.siren_expiry[CHANNEL].when() - asyncio.get_running_loop().time()
    assert station_module.ALARM_TEST_EXPIRY_S - 1 < due <= station_module.ALARM_TEST_EXPIRY_S
    await _frames(siren, fake, (SIREN, 0, 0, CHANNEL))
    assert siren.device_alarm_on(CAMERA.device_sn) is False
    assert not siren._alarms.siren_expiry
    assert _alarm_changes(events) == [
        (CAMERA.device_sn, True, None, None),
        (CAMERA.device_sn, False, None, 0),
    ]
    assert _alarm_tests(events) == [True, False]


async def test_an_alarm_test_without_its_off_frame_reads_off_after_its_expiry(
    siren: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station_module, "ALARM_TEST_EXPIRY_S", 0.05)
    events = _changes(siren)
    assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    assert siren.device_alarm_on(CAMERA.device_sn) is True
    await _until(lambda: siren.device_alarm_on(CAMERA.device_sn) is False)
    assert not siren._alarms.siren_expiry
    assert _alarm_changes(events) == [
        (CAMERA.device_sn, True, None, None),
        (CAMERA.device_sn, False, None, None),
    ]
    assert _alarm_tests(events) == [True, True]


async def test_an_alarm_test_start_keeps_a_siren_frames_own_expiry(
    siren: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A siren already reported on keeps the expiry of its frame's time left."""
    monkeypatch.setattr(station_module, "ALARM_TEST_EXPIRY_S", 0.05)
    await _frames(siren, fake, (SIREN, 10, 30, CHANNEL))
    timer = siren._alarms.siren_expiry[CHANNEL]
    assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    assert siren._alarms.siren_expiry[CHANNEL] is timer
    await asyncio.sleep(0.1)
    assert siren.device_alarm_on(CAMERA.device_sn) is True


@pytest.mark.parametrize("event_type", [53, 58])
@pytest.mark.parametrize("started", [False, True])
async def test_an_alarm_test_stop_leaves_a_siren_frames_on_state(
    siren: Station, fake: FakeStation, event_type: int, started: bool
) -> None:
    """A siren the station sounds for its own reason stays on through the stop's
    receipt, with its frame's expiry pending; a test start in between does not take it
    over. An automation's alarm is reported ``[53, 0]``; a mode's (58, named by the app)
    is read the same way."""
    await _frames(siren, fake, (SIREN, event_type, 0, CHANNEL))
    timer = siren._alarms.siren_expiry[CHANNEL]
    events = _changes(siren)
    if started:
        assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    assert await siren.async_stop_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    assert siren.device_alarm_on(CAMERA.device_sn) is True
    assert siren._alarms.siren_expiry[CHANNEL] is timer
    assert not timer.cancelled()
    assert _alarm_changes(events) == []


async def test_a_siren_frame_during_the_alarm_test_takes_its_state_over(
    siren: Station, fake: FakeStation
) -> None:
    """An on frame after the test's start: the state and its expiry are the frame's, and
    the stop's receipt leaves them."""
    assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    await _frames(siren, fake, (SIREN, 53, 0, CHANNEL))
    due = siren._alarms.siren_expiry[CHANNEL].when() - asyncio.get_running_loop().time()
    assert due > station_module.ALARM_TEST_EXPIRY_S
    assert await siren.async_stop_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    assert siren.device_alarm_on(CAMERA.device_sn) is True
    assert CHANNEL in siren._alarms.siren_expiry


@pytest.mark.parametrize("test_first", [True, False])
async def test_a_station_alarm_taking_over_a_running_test_is_announced(
    siren: Station, fake: FakeStation, test_first: bool
) -> None:
    """A siren frame on during a running test announces the change of meaning (on stays
    on, ``alarm_test`` False, the frame's type); a test started while a frame holds the
    state announces nothing. Either way the off frame announces the off, no test."""
    events = _changes(siren)
    if test_first:
        assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
        await _frames(siren, fake, (SIREN, 53, 0, CHANNEL))
    else:
        await _frames(siren, fake, (SIREN, 53, 0, CHANNEL))
        assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    assert siren.device_alarm_on(CAMERA.device_sn) is True
    assert await siren.async_stop_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    await _frames(siren, fake, (SIREN, 53, 0, CHANNEL), (SIREN, 0, 0, CHANNEL))
    assert siren.device_alarm_on(CAMERA.device_sn) is False
    on_frame, off_frame = (CAMERA.device_sn, True, None, 53), (CAMERA.device_sn, False, None, 0)
    if test_first:
        assert _alarm_changes(events) == [(CAMERA.device_sn, True, None, None), on_frame, off_frame]
        assert _alarm_tests(events) == [True, False, False]
    else:
        assert _alarm_changes(events) == [on_frame, off_frame]
        assert _alarm_tests(events) == [False, False]


async def test_a_second_alarm_test_start_restarts_its_expiry(siren: Station) -> None:
    events = _changes(siren)
    assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    first = siren._alarms.siren_expiry[CHANNEL]
    assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    assert first.cancelled()
    assert not siren._alarms.siren_expiry[CHANNEL].cancelled()
    assert siren.device_alarm_on(CAMERA.device_sn) is True
    assert _alarm_changes(events) == [(CAMERA.device_sn, True, None, None)]


@pytest.mark.parametrize("ended_by", ["off frame", "stop"])
async def test_an_alarm_test_started_again_after_it_ended_reads_on(
    siren: Station, fake: FakeStation, ended_by: str
) -> None:
    """A test that ended (the station's off frame, or its stop) and is started again
    reads on again, with its expiry and a second on change."""
    events = _changes(siren)
    assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    if ended_by == "stop":
        assert await siren.async_stop_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    else:
        await _frames(siren, fake, (SIREN, 0, 0, CHANNEL))
    assert siren.device_alarm_on(CAMERA.device_sn) is False
    assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    assert siren.device_alarm_on(CAMERA.device_sn) is True
    due = siren._alarms.siren_expiry[CHANNEL].when() - asyncio.get_running_loop().time()
    assert station_module.ALARM_TEST_EXPIRY_S - 1 < due <= station_module.ALARM_TEST_EXPIRY_S
    assert [on for _, on, _, _ in _alarm_changes(events)] == [True, False, True]
    assert _alarm_tests(events)[-1] is True


async def test_an_accessory_alarm_without_even_an_ack_times_out(
    siren: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Neither receipt nor transport ACK: ``DeviceTimeoutError`` for start and stop (not
    the acknowledged-without-receipt error), the state unchanged."""
    fake.unanswered_commands = {1826, 1871}
    await siren.session.async_connect()
    monkeypatch.setattr(siren.session._link, "acked", lambda _indices, _channel=0: False)
    async with asyncio.timeout(3):
        with pytest.raises(DeviceTimeoutError):
            await siren.async_trigger_device_alarm(CAMERA.device_sn, timeout=0.3)
        with pytest.raises(DeviceTimeoutError):
            await siren.async_stop_device_alarm(CAMERA.device_sn, timeout=0.3)
    assert siren.device_alarm_on(CAMERA.device_sn) is None
    assert not siren._alarms.siren_expiry


async def test_a_failing_receipt_hook_still_delivers(
    siren: Station, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The state hook the receipt calls raises: logged as a warning, and the receipt
    still ends the wait as ``DELIVERED``."""

    def boom(*_: object, **__: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(siren._alarms, "on_alarm_test", boom)
    with caplog.at_level(logging.WARNING, logger=session_module.__name__):
        async with asyncio.timeout(1):
            outcome = await siren.async_trigger_device_alarm(CAMERA.device_sn)
    assert outcome is CommandOutcome.DELIVERED
    (record,) = [r for r in caplog.records if "receipt hook failed" in r.getMessage()]
    assert record.levelno == logging.WARNING
    assert record.name == session_module.__name__
    assert record.exc_info is not None


async def test_a_stop_without_a_running_test_sets_no_state(siren: Station) -> None:
    assert await siren.async_stop_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    assert siren.device_alarm_on(CAMERA.device_sn) is None


@pytest.mark.parametrize("start", [True, False])
async def test_a_call_cancelled_after_the_receipt_keeps_the_state_the_station_took(
    siren: Station, start: bool
) -> None:
    """The caller is cancelled right after the station's receipt 0 arrived, before the
    call returns: the state still follows the request the station took."""
    if not start:
        assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    session = siren.session
    dispatch = session._dispatch
    call: asyncio.Task[CommandOutcome] | None = None

    def cancel_after_receipt(inbound: Any) -> None:
        dispatch(inbound)
        if inbound.receipt() == 0 and call is not None:
            call.cancel()

    session._dispatch = cancel_after_receipt  # type: ignore[method-assign]
    alarm = siren.async_trigger_device_alarm if start else siren.async_stop_device_alarm
    call = asyncio.create_task(alarm(CAMERA.device_sn))
    async with asyncio.timeout(3):
        with pytest.raises(asyncio.CancelledError):
            await call
    assert siren.device_alarm_on(CAMERA.device_sn) is start
    assert (CHANNEL in siren._alarms.siren_expiry) is start


def test_the_alarm_test_expiry_outlasts_the_reported_test() -> None:
    assert station_module.ALARM_TEST_EXPIRY_S > 10


# ── state: Station.device_alarm_on and DeviceAlarmChanged ─────────────────────

SIREN, TONE = FrameType.SIREN_NOTIFY, FrameType.ALARM_TONE_NOTIFY


async def _until(predicate: Callable[[], bool]) -> None:
    async with asyncio.timeout(3):
        while not predicate():
            await asyncio.sleep(0.01)


def _changes(station: Station) -> list[Event]:
    events: list[Event] = []
    station.subscribe(events.append)
    return events


def _alarm_changes(events: list[Event]) -> list[tuple[str, bool, DeviceAlarm | None, int | None]]:
    return [
        (e.device_sn, e.on, e.alarm, e.event_type)
        for e in events
        if isinstance(e, DeviceAlarmChanged)
    ]


def _alarm_tests(events: list[Event]) -> list[bool]:
    """Each DeviceAlarmChanged's ``alarm_test`` marker."""
    return [e.alarm_test for e in events if isinstance(e, DeviceAlarmChanged)]


async def _frames(station: Station, fake: FakeStation, *frames: tuple[int, int, int, int]) -> None:
    """Send ``(type, event_type, seconds, channel)`` frames, then wait until the last one
    (a light frame marks it) was taken."""
    if not station.session.connected:
        await station.session.async_connect()
    marks: list[int] = []
    unsubscribe = station.session.add_alarm_listener(
        lambda frame: marks.append(1) if frame.param_id == FrameType.LIGHT_NOTIFY else None
    )
    try:
        for ftype, event_type, seconds, channel in frames:
            fake.send_alarm_frame(ftype, event_type, seconds, channel=channel)
        fake.send_alarm_frame(FrameType.LIGHT_NOTIFY, 0, channel=CHANNEL)
        await _until(lambda: bool(marks))
    finally:
        unsubscribe()


async def test_a_siren_devices_state_follows_its_siren_frames(
    station: Station, fake: FakeStation
) -> None:
    """None before any frame; on and off from the device-siren frame on its channel, one
    event per transition, the choice whose request sends the frame's type named."""
    events = _changes(station)
    camera = CAMERA.device_sn
    assert station.device_alarm_on(camera) is None
    await station.async_trigger_device_alarm(camera)
    assert station.device_alarm_on(camera) is True
    await station.async_stop_device_alarm(camera)
    assert station.device_alarm_on(camera) is False
    await _frames(station, fake, (SIREN, 23, 30, CHANNEL))
    assert station.device_alarm_on(camera) is True
    assert _alarm_changes(events) == [
        (camera, True, DeviceAlarm.SOUND, 10),
        (camera, False, None, 0),
        (camera, True, DeviceAlarm.SOUND_AND_LIGHT, 23),
    ]
    change = next(e for e in events if isinstance(e, DeviceAlarmChanged))
    assert change.station_sn == HB3.device_sn


async def test_arming_frames_that_change_nothing_emit_nothing(
    station: Station, fake: FakeStation
) -> None:
    """``[0, 0]`` before any alarm reads off without an event; a detection's siren (25)
    is on with no choice named; a repeated state emits nothing."""
    events = _changes(station)
    camera = CAMERA.device_sn
    await _frames(station, fake, (SIREN, 0, 0, CHANNEL), (TONE, 0, 0, CHANNEL))
    assert station.device_alarm_on(camera) is False
    await _frames(
        station,
        fake,
        (SIREN, 25, 30, CHANNEL),
        (SIREN, 25, 29, CHANNEL),
        (SIREN, 0, 0, CHANNEL),
        (SIREN, 0, 0, CHANNEL),
    )
    assert _alarm_changes(events) == [(camera, True, None, 25), (camera, False, None, 0)]


@pytest.mark.parametrize("stop", [1, 15, 16, 17])
async def test_a_stop_code_turns_the_siren_off(
    station: Station, fake: FakeStation, stop: int
) -> None:
    await _frames(station, fake, (SIREN, 10, 30, CHANNEL), (SIREN, stop, 0, CHANNEL))
    assert station.device_alarm_on(CAMERA.device_sn) is False


async def test_each_channel_has_its_own_siren_state(fake: FakeStation) -> None:
    other = dataclasses.replace(CAMERA, device_sn=SYNTHETIC.camera_sn[:-1] + "1", channel=4)
    station = _station(fake, [CAMERA, other])
    events = _changes(station)
    try:
        await _frames(station, fake, (SIREN, 10, 30, 4), (SIREN, 10, 30, 9))
        assert station.device_alarm_on(other.device_sn) is True
        assert station.device_alarm_on(CAMERA.device_sn) is None
    finally:
        await station.async_close()
    assert _alarm_changes(events) == [(other.device_sn, True, DeviceAlarm.SOUND, 10)]


async def test_the_stations_own_serial_is_its_station_alarm(station: Station) -> None:
    """A HomeBase's own serial reads :attr:`Station.alarming`: None before any alarm
    change, one event per transition, none for another station's change."""
    events = _changes(station)
    hub = HB3.device_sn
    assert station.device_alarm_on(hub) is None
    station.note_alarm(AlarmChanged(station_sn=hub, alarming=False, source=EventSource.P2P))
    assert station.device_alarm_on(hub) is False
    for alarming in (True, True, False):
        station.note_alarm(
            AlarmChanged(
                station_sn=hub,
                alarming=alarming,
                source=EventSource.CLOUD,
                event_type=3 if alarming else None,
            )
        )
    station.note_alarm(
        AlarmChanged(station_sn=CAMERA.device_sn, alarming=True, source=EventSource.P2P)
    )
    assert station.device_alarm_on(hub) is False
    assert _alarm_changes(events) == [(hub, True, None, 3), (hub, False, None, None)]


async def test_a_device_without_an_alarm_or_not_paired_has_no_state(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    _without_alarm(monkeypatch, "T8210")
    station = _station(fake, [_camera("T8210")])
    stranger = SYNTHETIC.camera_sn[:-1] + "9"
    events = _changes(station)
    try:
        await _frames(station, fake, (SIREN, 10, 30, CHANNEL))
        station.note_alarm(
            AlarmChanged(station_sn=HB3.device_sn, alarming=True, source=EventSource.P2P)
        )
        assert station.device_alarm_on(CAMERA.device_sn) is None
        assert station.device_alarm_on(stranger) is None
    finally:
        await station.async_close()
    assert _alarm_changes(events) == [(HB3.device_sn, True, None, None)]


async def test_a_device_whose_alarm_is_the_station_tone_follows_the_station_alarm(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A device whose handler sends SET_TONE_FILE sounds the station's alarm tone: its
    state is the station's alarm, whichever channel the tone frame names; its channel's
    siren frame is not its state."""
    _only_product(monkeypatch, (1201, 10), (1201, 10))
    station = _station(fake, [_camera("T9ZZ9")])
    camera = CAMERA.device_sn
    events = _changes(station)
    try:
        await _frames(station, fake, (SIREN, 10, 30, CHANNEL))
        assert station.device_alarm_on(camera) is None
        await _frames(station, fake, (TONE, 10, 30, 0))
        assert station.device_alarm_on(camera) is True
        await _frames(station, fake, (SIREN, 0, 0, CHANNEL), (TONE, 16, 0, 255))
        assert station.device_alarm_on(camera) is False
    finally:
        await station.async_close()
    assert _alarm_changes(events) == [
        (camera, True, DeviceAlarm.SOUND, 10),
        (camera, False, None, 16),
    ]


async def test_an_off_frame_names_no_choice(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Even where a start request sends an off type (1 here), an off report names none."""
    _only_product(monkeypatch, (1202, 1), (1202, 0))
    station = _station(fake, [_camera("T9ZZ9")])
    events = _changes(station)
    try:
        await _frames(station, fake, (SIREN, 10, 30, CHANNEL), (SIREN, 1, 0, CHANNEL))
    finally:
        await station.async_close()
    assert _alarm_changes(events) == [
        (CAMERA.device_sn, True, None, 10),
        (CAMERA.device_sn, False, None, 1),
    ]


async def test_a_paired_device_without_a_channel_has_no_state(fake: FakeStation) -> None:
    """A device with an alarm but no channel reads None and is skipped, not raised, when
    a siren frame reports its station's devices."""
    loose = dataclasses.replace(CAMERA, device_sn=SYNTHETIC.camera_sn[:-1] + "2", channel=None)
    station = _station(fake, [loose, CAMERA])
    events = _changes(station)
    try:
        assert station.device_alarms(loose.device_sn)
        assert station.device_alarm_on(loose.device_sn) is None
        await _frames(station, fake, (SIREN, 10, 30, CHANNEL))
        assert station.device_alarm_on(loose.device_sn) is None
    finally:
        await station.async_close()
    assert _alarm_changes(events) == [(CAMERA.device_sn, True, DeviceAlarm.SOUND, 10)]


async def test_a_failing_alarm_listener_does_not_stop_the_others(
    station: Station, fake: FakeStation
) -> None:
    """A listener that raises, called before the station's: the tone frame still ends in
    AlarmChanged and the station still takes this and later frames."""

    def boom(frame: object) -> None:
        raise RuntimeError("listener")

    station.session._alarm_listeners.insert(0, boom)
    events = _changes(station)
    await _frames(station, fake, (TONE, 4, 30, CHANNEL))
    assert [e.alarming for e in events if isinstance(e, AlarmChanged)] == [True]
    assert station.device_alarm_on(HB3.device_sn) is True
    await _frames(station, fake, (SIREN, 10, 30, CHANNEL))
    assert station.device_alarm_on(CAMERA.device_sn) is True


# ── siren accessories: their frames read by type ─────────────────────────────


def _due(station: Station) -> float:
    """Seconds until the pending off of :data:`CHANNEL`."""
    return station._alarms.siren_expiry[CHANNEL].when() - asyncio.get_running_loop().time()


def _accessory_due() -> float:
    return station_module.ACCESSORY_ALARM_WINDOW_S + station_module.SIREN_EXPIRY_MARGIN_S


async def test_a_siren_a_station_rule_sounds_reads_on_until_its_off_frame(
    siren: Station, fake: FakeStation
) -> None:
    """The station's alarm sounds a siren accessory by an automation: the station reports
    it as ``[53, 0]`` on the siren's channel, read on with its event type (not an alarm
    test) until the ``[0, 0]`` that follows the alarm's stop."""
    fake.tone_frames = True
    fake.rule_sirens = (CHANNEL,)
    events = _changes(siren)
    sn = CAMERA.device_sn
    assert await siren.async_trigger_alarm() is CommandOutcome.APPLIED
    await _until(lambda: siren.device_alarm_on(sn) is True)
    assert _due(siren) == pytest.approx(_accessory_due(), abs=0.5)
    assert await siren.async_stop_alarm() is CommandOutcome.APPLIED
    await _until(lambda: siren.device_alarm_on(sn) is False)
    assert not siren._alarms.siren_expiry
    own = [e for e in events if isinstance(e, DeviceAlarmChanged) and e.device_sn == sn]
    assert [(e.on, e.alarm, e.event_type, e.alarm_test) for e in own] == [
        (True, None, RULE_SIREN_TYPE, False),
        (False, None, 0, False),
    ]


@pytest.mark.parametrize(
    ("on_frame", "off_frame"),
    [((53, 0), (0, 0)), ((58, 0), (0, 0)), ((53, 10), (16, 5)), ((10, 30000), (1, 3))],
)
async def test_a_siren_accessorys_frame_reads_its_type_whatever_the_seconds(
    siren: Station,
    fake: FakeStation,
    on_frame: tuple[int, int],
    off_frame: tuple[int, int],
) -> None:
    """On a siren accessory's channel the seconds are not read: an on type reads on, its
    off due after the app's window plus the margin, and an off type reads off."""
    events = _changes(siren)
    sn = CAMERA.device_sn
    await _frames(siren, fake, (SIREN, *on_frame, CHANNEL))
    assert siren.device_alarm_on(sn) is True
    assert _due(siren) == pytest.approx(_accessory_due(), abs=0.5)
    await _frames(siren, fake, (SIREN, *off_frame, CHANNEL))
    assert siren.device_alarm_on(sn) is False
    assert not siren._alarms.siren_expiry
    assert _alarm_changes(events) == [
        (sn, True, None, on_frame[0]),
        (sn, False, None, off_frame[0]),
    ]
    assert _alarm_tests(events) == [False, False]


async def test_a_siren_accessory_without_its_off_frame_reads_off_after_the_window(
    siren: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The window is read when the frame arrives; without an off frame the state reads off
    when it and the margin have passed."""
    monkeypatch.setattr(station_module, "ACCESSORY_ALARM_WINDOW_S", 0.05)
    monkeypatch.setattr(station_module, "SIREN_EXPIRY_MARGIN_S", 0.0)
    events = _changes(siren)
    sn = CAMERA.device_sn
    await _frames(siren, fake, (SIREN, 53, 0, CHANNEL))
    assert siren.device_alarm_on(sn) is True
    await _until(lambda: siren.device_alarm_on(sn) is False)
    assert not siren._alarms.siren_expiry
    assert _alarm_changes(events) == [(sn, True, None, 53), (sn, False, None, None)]
    assert _alarm_tests(events) == [False, False]


async def test_the_stations_alarm_end_leaves_a_siren_accessory_to_its_own_frame(
    siren: Station, fake: FakeStation
) -> None:
    """The station's own alarm off (``[16, 0]`` on 255, ``[0, 0]`` on 0) does not end the
    siren's state: the station reports the siren's end on the siren's channel."""
    await _frames(siren, fake, (SIREN, 53, 0, CHANNEL), (TONE, 16, 0, 255), (TONE, 0, 0, 0))
    assert siren.device_alarm_on(CAMERA.device_sn) is True


async def test_only_a_siren_accessorys_channel_reads_frames_by_type(fake: FakeStation) -> None:
    """A camera on another channel of the same station keeps the time-left reading:
    ``[53, 0]`` there changes nothing."""
    other = dataclasses.replace(CAMERA, device_sn=SYNTHETIC.camera_sn[:-1] + "1", channel=4)
    station = _station(fake, [_camera("T8970"), other])
    try:
        await _frames(station, fake, (SIREN, 53, 0, 4), (SIREN, 53, 0, CHANNEL))
        assert station.device_alarm_on(other.device_sn) is None
        assert station.device_alarm_on(CAMERA.device_sn) is True
    finally:
        await station.async_close()


async def test_a_sensor_whose_alarm_is_the_camera_form_reads_its_frames_by_type(
    fake: FakeStation,
) -> None:
    """A model the app files as a sensor reads by type also where its own alarm is the
    camera's request (1202 type 10): ``[10, 0]`` reads on with its choice, ``[10, 30]``
    keeps the app's window, not its 30 s."""
    station = _station(fake, [_camera("T870G")])
    events = _changes(station)
    sn = CAMERA.device_sn
    try:
        await _frames(station, fake, (SIREN, 10, 0, CHANNEL))
        assert station.device_alarm_on(sn) is True
        await _frames(station, fake, (SIREN, 10, 30, CHANNEL))
        assert _due(station) == pytest.approx(_accessory_due(), abs=0.5)
        await _frames(station, fake, (SIREN, 0, 0, CHANNEL))
        assert station.device_alarm_on(sn) is False
    finally:
        await station.async_close()
    assert _alarm_changes(events) == [(sn, True, DeviceAlarm.SOUND, 10), (sn, False, None, 0)]


async def test_a_repeated_on_frame_restarts_the_accessory_window(
    siren: Station, fake: FakeStation
) -> None:
    """Each on frame on an accessory's channel sets its pending off anew."""
    await _frames(siren, fake, (SIREN, 53, 0, CHANNEL))
    first = siren._alarms.siren_expiry[CHANNEL]
    await asyncio.sleep(0.5)
    await _frames(siren, fake, (SIREN, 53, 0, CHANNEL))
    second = siren._alarms.siren_expiry[CHANNEL]
    assert second is not first
    assert first.cancelled()
    assert second.when() > first.when() + 0.4
    assert _due(siren) == pytest.approx(_accessory_due(), abs=0.2)


async def test_an_accessory_without_a_channel_leaves_the_cameras_reading(
    fake: FakeStation,
) -> None:
    """A siren accessory paired without a channel binds no channel: a camera's ``[53, 0]``
    still changes nothing."""
    loose = dataclasses.replace(
        CAMERA,
        device_sn=SYNTHETIC.camera_sn[:-1] + "2",
        channel=None,
        raw={"device_new_pn": "T8970"},
    )
    station = _station(fake, [loose, CAMERA])
    try:
        assert station.device_alarms(loose.device_sn)
        await _frames(station, fake, (SIREN, 53, 0, CHANNEL))
        assert station.device_alarm_on(CAMERA.device_sn) is None
        assert station.device_alarm_on(loose.device_sn) is None
    finally:
        await station.async_close()


def test_the_accessory_window_is_the_apps() -> None:
    """The app reads a siren accessory's alarm for 25 s after its frame; longer than the
    alarm test's own bound."""
    assert station_module.ACCESSORY_ALARM_WINDOW_S == 25.0
    assert station_module.ACCESSORY_ALARM_WINDOW_S > station_module.ALARM_TEST_EXPIRY_S


# ── expiry: an on state lasts its time left ──────────────────────────────────


@pytest.fixture
def short_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 1 s siren expires 50 ms after its frame."""
    monkeypatch.setattr(station_module, "SIREN_EXPIRY_MARGIN_S", -0.95)


@pytest.mark.usefixtures("short_expiry")
async def test_a_siren_without_its_end_frame_reads_off_when_its_time_runs_out(
    station: Station, fake: FakeStation
) -> None:
    events = _changes(station)
    camera = CAMERA.device_sn
    await _frames(station, fake, (SIREN, 10, 1, CHANNEL))
    assert station.device_alarm_on(camera) is True
    await _until(lambda: station.device_alarm_on(camera) is False)
    assert not station._alarms.siren_expiry
    assert _alarm_changes(events) == [
        (camera, True, DeviceAlarm.SOUND, 10),
        (camera, False, None, None),
    ]
    assert _alarm_tests(events) == [False, False]


@pytest.mark.usefixtures("short_expiry")
async def test_the_next_frame_replaces_or_cancels_the_expiry(
    station: Station, fake: FakeStation
) -> None:
    """A later on frame restarts the countdown from its own time left; an off frame
    cancels it, so nothing more is emitted."""
    events = _changes(station)
    camera = CAMERA.device_sn
    await _frames(station, fake, (SIREN, 10, 1, CHANNEL), (SIREN, 10, 30, CHANNEL))
    await asyncio.sleep(0.1)
    assert station.device_alarm_on(camera) is True
    await _frames(station, fake, (SIREN, 0, 0, CHANNEL))
    assert not station._alarms.siren_expiry
    await _frames(station, fake, (SIREN, 10, 1, CHANNEL), (SIREN, 16, 0, CHANNEL))
    await asyncio.sleep(0.1)
    assert _alarm_changes(events) == [
        (camera, True, DeviceAlarm.SOUND, 10),
        (camera, False, None, 0),
        (camera, True, DeviceAlarm.SOUND, 10),
        (camera, False, None, 16),
    ]


async def test_frames_the_app_ignores_change_nothing(station: Station, fake: FakeStation) -> None:
    """An on type with no time left, an off type with time left: no state, no event, the
    running expiry kept."""
    events = _changes(station)
    camera = CAMERA.device_sn
    await _frames(station, fake, (SIREN, 10, 0, CHANNEL))
    assert station.device_alarm_on(camera) is None
    await _frames(station, fake, (SIREN, 10, 30, CHANNEL))
    timer = station._alarms.siren_expiry[CHANNEL]
    await _frames(
        station, fake, (SIREN, 16, 5, CHANNEL), (SIREN, 1, 5, CHANNEL), (SIREN, 25, 0, CHANNEL)
    )
    assert station.device_alarm_on(camera) is True
    assert station._alarms.siren_expiry[CHANNEL] is timer
    assert _alarm_changes(events) == [(camera, True, DeviceAlarm.SOUND, 10)]


async def test_closing_the_station_cancels_the_expiry(fake: FakeStation) -> None:
    station = _station(fake)
    await _frames(station, fake, (SIREN, 10, 30, CHANNEL))
    timer = station._alarms.siren_expiry[CHANNEL]
    await station.async_close()
    assert timer.cancelled()
    assert not station._alarms.siren_expiry
    assert station.device_alarm_on(CAMERA.device_sn) is None


async def test_closing_the_station_forgets_a_running_alarm_test(
    siren: Station, fake: FakeStation
) -> None:
    assert await siren.async_trigger_device_alarm(CAMERA.device_sn) is CommandOutcome.DELIVERED
    timer = siren._alarms.siren_expiry[CHANNEL]
    await siren.async_close()
    assert timer.cancelled()
    assert not siren._alarms.siren_expiry
    assert not siren._alarms.alarm_tests
    assert siren.device_alarm_on(CAMERA.device_sn) is None


@pytest.mark.parametrize("left", [30, 30000])
async def test_the_expiry_is_due_the_time_left_plus_the_margin(
    station: Station, fake: FakeStation, left: int
) -> None:
    """30 s as seconds or as milliseconds (above 1000): the off is due 30 s plus
    :data:`~eufy_home_security.station.SIREN_EXPIRY_MARGIN_S` after the frame."""
    await _frames(station, fake, (SIREN, 10, left, CHANNEL))
    delay = station._alarms.siren_expiry[CHANNEL].when() - asyncio.get_running_loop().time()
    assert delay == pytest.approx(30 + station_module.SIREN_EXPIRY_MARGIN_S, abs=0.5)


async def test_the_expiry_margin_is_read_when_the_frame_arrives(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A margin patched on ``station`` after the station was built applies to the next
    frame."""
    monkeypatch.setattr(station_module, "SIREN_EXPIRY_MARGIN_S", 7.0)
    await _frames(station, fake, (SIREN, 10, 30, CHANNEL))
    delay = station._alarms.siren_expiry[CHANNEL].when() - asyncio.get_running_loop().time()
    assert delay == pytest.approx(37.0, abs=0.5)


async def test_a_failing_expiry_is_logged_with_the_siren_off(
    station: Station, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    station._alarms.sirens[CHANNEL] = True

    def boom(*_: object) -> None:
        raise RuntimeError("emit")

    monkeypatch.setattr(station._alarms, "emit_device_alarms", boom)
    with caplog.at_level(logging.ERROR, logger=station_module.__name__):
        station._alarms._expire_siren(CHANNEL)
    assert station._alarms.sirens[CHANNEL] is False
    assert "siren expiry on channel 3 failed" in caplog.text


async def test_managed_alarm_bridge_uses_generated_native_requests(
    siren: Station, fake: FakeStation
) -> None:
    await siren.session.async_connect()

    operation = siren._alarms._new_managed_alarm(
        CAMERA.device_sn,
        duration=0.1,
    )

    async with asyncio.timeout(3):
        await operation.run()

    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]
    assert fake.received_header_channels == [CHANNEL, CHANNEL]
    assert _accessory_bodies(fake, 1826) == [_accessory_alarm(1826)]
    assert _accessory_bodies(fake, 1871) == [_accessory_alarm(1871)]
    assert siren.device_alarm_on(CAMERA.device_sn) is False
    assert not siren._alarms.alarm_tests
    assert not siren._alarms.siren_expiry


async def test_managed_alarm_bridge_preserves_native_state_but_ignores_off_for_schedule(
    siren: Station, fake: FakeStation
) -> None:
    await siren.session.async_connect()

    operation = siren._alarms._new_managed_alarm(
        CAMERA.device_sn,
        duration=10.0,
    )

    task = asyncio.create_task(operation.run())

    try:
        async with asyncio.timeout(8):
            await _until(lambda: siren.device_alarm_on(CAMERA.device_sn) is True)

            await _frames(siren, fake, (SIREN, 0, 0, CHANNEL))

            assert siren.device_alarm_on(CAMERA.device_sn) is False
            assert not task.done()

            while len(fake.received) < 2:
                await asyncio.sleep(0.01)

            assert [obj["cmd"] for obj in fake.received] == [1826, 1826]
    finally:
        operation.request_stop()
        await asyncio.wait_for(task, 3)

    assert [obj["cmd"] for obj in fake.received] == [1826, 1826, 1871]
    assert siren.device_alarm_on(CAMERA.device_sn) is False


async def test_managed_alarm_bridge_refuses_camera_and_homebase(
    station: Station, fake: FakeStation
) -> None:
    for device_sn in (CAMERA.device_sn, HB3.device_sn):
        with pytest.raises(UnsupportedError, match="accessory alarm test"):
            station._alarms._new_managed_alarm(device_sn)

    assert fake.received == []


async def test_managed_alarm_bridge_requires_existing_connection(
    siren: Station, fake: FakeStation
) -> None:
    with pytest.raises(StationUnreachableError, match="existing connection"):
        siren._alarms._new_managed_alarm(CAMERA.device_sn)

    assert fake.received == []
    assert not siren.session.connected


async def test_managed_alarm_bridge_refuses_ambiguous_binding(
    fake: FakeStation,
) -> None:
    other = dataclasses.replace(
        CAMERA,
        device_sn=SYNTHETIC.camera_sn[:-1] + "1",
    )
    assert other.device_sn != CAMERA.device_sn

    station = _station(fake, [_camera("T8970"), other])

    try:
        await station.session.async_connect()

        with pytest.raises(UnsupportedError, match="unambiguous"):
            station._alarms._new_managed_alarm(CAMERA.device_sn)

        assert fake.received == []
    finally:
        await station.async_close()


async def test_managed_alarm_bridge_rechecks_binding_under_lock(
    siren: Station, fake: FakeStation
) -> None:
    await siren.session.async_connect()

    operation = siren._alarms._new_managed_alarm(
        CAMERA.device_sn,
        duration=10.0,
    )

    async with siren.session._op_lock:
        task = asyncio.create_task(operation.run())
        await asyncio.sleep(0)

        assert not task.done()
        assert fake.received == []

        siren.update_sub_devices(
            [
                dataclasses.replace(_camera("T8970"), channel=CHANNEL + 1),
            ]
        )

    await asyncio.wait_for(task, 3)

    assert fake.received == []


async def test_managed_alarm_bridge_does_not_apply_receipt_to_moved_device(
    siren: Station, fake: FakeStation
) -> None:
    await siren.session.async_connect()
    fake.unanswered_commands.add(1826)

    operation = siren._alarms._new_managed_alarm(
        CAMERA.device_sn,
        duration=10.0,
        timeout=2.0,
    )

    task = asyncio.create_task(operation.run())

    try:
        async with asyncio.timeout(3):
            while not fake.received:
                await asyncio.sleep(0.01)

            siren.update_sub_devices(
                [
                    dataclasses.replace(_camera("T8970"), channel=CHANNEL + 1),
                ]
            )

            fake.send_receipt(
                FrameType.CMD_TRANSFER,
                0,
                dev_type=CHANNEL,
            )
    finally:
        operation.request_stop()
        await asyncio.wait_for(task, 3)

    assert [obj["cmd"] for obj in fake.received] == [1826]
    assert CHANNEL not in siren._alarms.sirens
    assert not siren._alarms.alarm_tests
    assert siren.device_alarm_on(CAMERA.device_sn) is None


async def test_managed_alarm_owner_duplicate_requests_share_operation(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()

    first = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0))

    try:
        await _until(lambda: siren.device_alarm_on(sn) is True)
        assert alarms.managed_alarm_running(sn)

        duplicate = asyncio.create_task(alarms.run_managed_alarm(sn, duration=30.0))
        await asyncio.sleep(0)

        assert len(alarms._managed) == 1
        assert not duplicate.done()
        assert [obj["cmd"] for obj in fake.received] == [1826]

        assert await alarms.stop_managed_alarm(sn) is True
        await asyncio.gather(first, duplicate)
    finally:
        await alarms.stop_managed_alarm(sn)
        await first

    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]
    assert not alarms.managed_alarm_running(sn)


async def test_managed_alarm_owner_cancelled_waiter_does_not_cancel_receipt(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()
    fake.unanswered_commands.add(1826)

    caller = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0, timeout=2.0))

    try:
        await _until(lambda: bool(fake.received))

        caller.cancel()
        with pytest.raises(asyncio.CancelledError):
            await caller

        assert alarms.managed_alarm_running(sn)

        stopping = asyncio.create_task(alarms.stop_managed_alarm(sn))
        await asyncio.sleep(0)

        assert not stopping.done()
        assert [obj["cmd"] for obj in fake.received] == [1826]

        fake.send_receipt(
            FrameType.CMD_TRANSFER,
            0,
            dev_type=CHANNEL,
        )

        assert await asyncio.wait_for(stopping, 3) is True
    finally:
        await alarms.stop_managed_alarm(sn)

    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]
    assert not alarms.managed_alarm_running(sn)


async def test_managed_alarm_owner_duplicate_stop_shares_cleanup(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()
    fake.unanswered_commands.add(1871)

    running = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0, timeout=2.0))

    try:
        await _until(lambda: siren.device_alarm_on(sn) is True)

        first = asyncio.create_task(alarms.stop_managed_alarm(sn))
        await _until(lambda: len(fake.received) == 2)

        second = asyncio.create_task(alarms.stop_managed_alarm(sn))
        await asyncio.sleep(0)

        assert alarms.managed_alarm_running(sn)
        assert not first.done()
        assert not second.done()
        assert [obj["cmd"] for obj in fake.received] == [1826, 1871]

        fake.send_receipt(
            FrameType.CMD_TRANSFER,
            0,
            dev_type=CHANNEL,
        )

        results = await asyncio.wait_for(
            asyncio.gather(first, second),
            3,
        )

        assert results[0] is True
        assert results[1] is True
        await running
    finally:
        await alarms.stop_managed_alarm(sn)
        await running

    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]
    assert not alarms.managed_alarm_running(sn)


async def test_managed_alarm_owner_state_is_independent_of_native_off(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()

    running = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0))

    try:
        await _until(lambda: siren.device_alarm_on(sn) is True)
        await _frames(siren, fake, (SIREN, 0, 0, CHANNEL))

        assert siren.device_alarm_on(sn) is False
        assert alarms.managed_alarm_running(sn)
    finally:
        await alarms.stop_managed_alarm(sn)
        await running

    assert not alarms.managed_alarm_running(sn)
    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]


async def test_managed_alarm_owner_releases_failed_operation(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()
    fake.refused_commands[1826] = -1

    with pytest.raises(CommandRejectedError):
        await alarms.run_managed_alarm(sn, duration=0.1)

    assert not alarms.managed_alarm_running(sn)
    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]

    fake.refused_commands.pop(1826)

    await alarms.run_managed_alarm(sn, duration=0.1)

    assert not alarms.managed_alarm_running(sn)
    assert [obj["cmd"] for obj in fake.received] == [
        1826,
        1871,
        1826,
        1871,
    ]


async def test_managed_alarm_owner_idle_stop_sends_nothing(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms

    assert not alarms.managed_alarm_running(sn)
    assert await alarms.stop_managed_alarm(sn) is False
    assert fake.received == []
    assert not siren.session.connected


async def test_managed_alarm_lifecycle_move_and_return_is_permanent(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    original = _camera("T8970")
    await siren.session.async_connect()

    running = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0))

    try:
        await _until(lambda: siren.device_alarm_on(sn) is True)

        # Both changes happen before the scheduler can run again.
        siren.update_sub_devices(
            [
                dataclasses.replace(original, channel=CHANNEL + 1),
            ]
        )
        siren.update_sub_devices([original])

        await asyncio.wait_for(asyncio.shield(running), 2)

        assert not alarms.managed_alarm_running(sn)
        assert [obj["cmd"] for obj in fake.received] == [1826]
    finally:
        await alarms.stop_managed_alarm(sn)
        await running


async def test_managed_alarm_lifecycle_firmware_change_invalidates(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()

    running = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0))

    try:
        await _until(lambda: siren.device_alarm_on(sn) is True)

        siren.update_sub_devices(
            [
                dataclasses.replace(
                    _camera("T8970"),
                    main_sw_version="9.8.7.6",
                ),
            ]
        )

        await asyncio.wait_for(asyncio.shield(running), 2)

        assert not alarms.managed_alarm_running(sn)
        assert [obj["cmd"] for obj in fake.received] == [1826]
    finally:
        await alarms.stop_managed_alarm(sn)
        await running


async def test_managed_alarm_lifecycle_unrelated_device_change_keeps_operation(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()

    running = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0))

    try:
        await _until(lambda: siren.device_alarm_on(sn) is True)

        other = dataclasses.replace(
            CAMERA,
            device_sn=SYNTHETIC.camera_sn[:-1] + "1",
            channel=CHANNEL + 1,
        )

        siren.update_sub_devices([_camera("T8970"), other])
        await asyncio.sleep(0)

        assert alarms.managed_alarm_running(sn)
        assert not running.done()
    finally:
        await alarms.stop_managed_alarm(sn)
        await running

    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]


async def test_managed_alarm_lifecycle_disconnect_ends_operation(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()

    running = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0))

    try:
        await _until(lambda: siren.device_alarm_on(sn) is True)

        # Closing the transport directly simulates the link becoming
        # unavailable without the Station's managed shutdown drain.
        await siren.session.async_close()

        await asyncio.wait_for(asyncio.shield(running), 5)

        assert not alarms.managed_alarm_running(sn)
        assert not siren.session.connected
        assert [obj["cmd"] for obj in fake.received] == [1826]
    finally:
        await alarms.stop_managed_alarm(sn)
        await running


async def test_managed_alarm_lifecycle_station_close_drains_cleanup(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()

    fake.unanswered_commands.add(1871)

    def link_connected() -> bool:
        return siren.session.connected

    running = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0, timeout=2.0))

    try:
        await _until(lambda: siren.device_alarm_on(sn) is True)

        closing = asyncio.create_task(siren.async_close())

        try:
            await _until(lambda: len(fake.received) == 2)

            assert [obj["cmd"] for obj in fake.received] == [1826, 1871]
            assert link_connected()
            assert not closing.done()
            assert alarms.managed_alarm_running(sn)

            with pytest.raises(StationUnreachableError, match="closing"):
                await alarms.run_managed_alarm(sn)

        finally:
            fake.send_receipt(
                FrameType.CMD_TRANSFER,
                0,
                dev_type=CHANNEL,
            )
            await asyncio.wait_for(asyncio.shield(closing), 3)

        await running

        assert not link_connected()
        assert not alarms.managed_alarm_running(sn)
        assert not siren._alarms.siren_expiry

        with pytest.raises(StationUnreachableError, match="closing"):
            await alarms.run_managed_alarm(sn)

    finally:
        await alarms.stop_managed_alarm(sn)
        await running

    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]


async def test_managed_alarm_coordination_native_start_busy_and_stop_shared(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()

    running = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0))

    try:
        await _until(lambda: siren.device_alarm_on(sn) is True)

        with pytest.raises(DeviceBusyError, match="managed sound"):
            await siren.async_trigger_device_alarm(sn)

        assert [obj["cmd"] for obj in fake.received] == [1826]

        outcome = await siren.async_stop_device_alarm(sn)

        assert outcome is CommandOutcome.DELIVERED
        await running
    finally:
        await alarms.stop_managed_alarm(sn)
        await running

    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]
    assert not alarms.managed_alarm_running(sn)


async def test_managed_alarm_coordination_native_request_blocks_managed_start(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()
    fake.unanswered_commands.add(1826)

    native = asyncio.create_task(siren.async_trigger_device_alarm(sn, timeout=2.0))

    try:
        await _until(lambda: bool(fake.received))

        with pytest.raises(DeviceBusyError, match="native alarm request"):
            await alarms.run_managed_alarm(sn, duration=0.1)

        assert not alarms.managed_alarm_running(sn)
        assert [obj["cmd"] for obj in fake.received] == [1826]
    finally:
        fake.send_receipt(
            FrameType.CMD_TRANSFER,
            0,
            dev_type=CHANNEL,
        )
        await asyncio.wait_for(native, 3)

    assert native.result() is CommandOutcome.DELIVERED
    assert not alarms._native_alarm_calls

    await siren.async_stop_device_alarm(sn)

    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]


async def test_managed_alarm_coordination_native_stop_before_first_start(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()

    running = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0))

    try:
        await asyncio.sleep(0)

        assert alarms.managed_alarm_running(sn)
        assert fake.received == []

        outcome = await siren.async_stop_device_alarm(sn)

        assert outcome is CommandOutcome.DELIVERED
        await running
    finally:
        await alarms.stop_managed_alarm(sn)
        await running

    assert [obj["cmd"] for obj in fake.received] == [1871]
    assert not alarms.managed_alarm_running(sn)


async def test_managed_alarm_coordination_concurrent_native_stops_share_outcome(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()
    fake.unanswered_commands.add(1871)

    running = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0, timeout=2.0))

    try:
        await _until(lambda: siren.device_alarm_on(sn) is True)

        first = asyncio.create_task(siren.async_stop_device_alarm(sn))
        await _until(lambda: len(fake.received) == 2)

        second = asyncio.create_task(siren.async_stop_device_alarm(sn))
        await asyncio.sleep(0)

        assert not first.done()
        assert not second.done()
        assert [obj["cmd"] for obj in fake.received] == [1826, 1871]

        fake.send_receipt(
            FrameType.CMD_TRANSFER,
            0,
            dev_type=CHANNEL,
        )

        results = await asyncio.wait_for(asyncio.gather(first, second), 3)

        assert results[0] is CommandOutcome.DELIVERED
        assert results[1] is CommandOutcome.DELIVERED
        await running
    finally:
        await alarms.stop_managed_alarm(sn)
        await running

    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]
    assert not alarms.managed_alarm_running(sn)


async def test_managed_alarm_coordination_native_stop_refuses_obsolete_binding(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()

    running = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0))

    try:
        await _until(lambda: siren.device_alarm_on(sn) is True)

        siren.update_sub_devices(
            [
                dataclasses.replace(_camera("T8970"), channel=CHANNEL + 1),
            ]
        )

        with pytest.raises(StationUnreachableError, match="without a confirmed"):
            await siren.async_stop_device_alarm(sn)

        await running
    finally:
        await alarms.stop_managed_alarm(sn)
        await running

    assert [obj["cmd"] for obj in fake.received] == [1826]
    assert not alarms.managed_alarm_running(sn)


async def test_managed_alarm_coordination_native_stop_propagates_rejection(
    siren: Station, fake: FakeStation
) -> None:
    sn = CAMERA.device_sn
    alarms = siren._alarms
    await siren.session.async_connect()
    fake.refused_commands[1871] = -1

    running = asyncio.create_task(alarms.run_managed_alarm(sn, duration=10.0))

    await _until(lambda: siren.device_alarm_on(sn) is True)

    with pytest.raises(CommandRejectedError) as stopped:
        await siren.async_stop_device_alarm(sn)

    with pytest.raises(CommandRejectedError) as completed:
        await running

    assert stopped.value.command == 1871
    assert completed.value.command == 1871
    assert [obj["cmd"] for obj in fake.received] == [1826, 1871]
    assert not alarms.managed_alarm_running(sn)
