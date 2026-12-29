"""``rtc/diagnostics.py``: the read-only WebRTC report, against the loopback fake station."""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import gc
import json
import logging
import struct
from collections.abc import AsyncIterator, Callable
from types import SimpleNamespace
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.exceptions import CommunicationError, MissingDependencyError
from eufy_home_security.p2p._json import MAX_JSON_DEPTH
from eufy_home_security.p2p.xzyh import encode_frame
from eufy_home_security.rtc import client as client_mod
from eufy_home_security.rtc import data_channel as data_channel_mod
from eufy_home_security.rtc import diagnostics as diag
from eufy_home_security.rtc import servers as servers_mod
from eufy_home_security.rtc import session as session_mod
from eufy_home_security.rtc.client import Call
from eufy_home_security.rtc.codec import CallKind, MessageType
from eufy_home_security.rtc.crypto import RtcSignalingCrypto
from eufy_home_security.rtc.data_channel import (
    LINK_HEADER_LEN,
    LINK_HEADER_LEN_OLD,
    DataMsgType,
    encode_kcp_prefix,
)
from eufy_home_security.rtc.diagnostics import (
    RtcStationReport,
    StepStatus,
    async_diagnose_station,
    ip_class,
    placeholder,
    rtc_stations,
)
from eufy_home_security.rtc.ice import IceLinkCounts, hold_relay, link_counts_of
from eufy_home_security.rtc.sdp import read_pbsdp
from eufy_home_security.rtc.session import ConnectStep, RtcSession
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.rtc import (
    APP_ID,
    CONTACT,
    DEVICE_INFO,
    LICENSE,
    TURN,
    FakeRtcServer,
    rtc_config,
)
from tests.json_depth import nested_lists
from tests.loopback import needs_second_loopback

NVR_SN = "T8N00" + SYNTHETIC.station_sn[5:]
"""A synthetic NVR serial (the eufy app reaches a T8N00 only over WebRTC)."""
TURN_USER = "synthetic-turn-user"
TURN_PASSWORD = "synthetic-turn-secret"
SDK = "1.1.0"
"""Below the T8N00's kcp_type-2 SDK: the client offers no framing bit."""


def station_entry(serial: str = NVR_SN, **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "device_sn": serial,
        "device_type": 0,
        "device_name": "Synthetic NVR",
        "device_new_pn": serial[:5],
        "p2p_did": SYNTHETIC.did,
        "p2p_license": LICENSE,
        "signaling_servers": ["https://127.0.0.1", "https://signal.example.com"],
        "main_sw_version": "1.3.0.0",
        "webrtc_sdk_version": SDK,
    }
    return entry | extra


def camera_entry(serial: str, parent: str, channel: int = 0) -> dict[str, Any]:
    return {
        "device_sn": serial,
        "device_type": 1,
        "device_name": "Synthetic camera",
        "device_new_pn": serial[:5],
        "parent_sn": parent,
        "device_channel": channel,
        "main_sw_version": "9.9.9.9",
    }


def devices(*entries: dict[str, Any]) -> list[CloudDevice]:
    return [CloudDevice.from_api(e) for e in entries]


@pytest.fixture
async def fake() -> AsyncIterator[FakeRtcServer]:
    seen: list[dict[str, Any]] = []
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))
    server = await FakeRtcServer().start()
    yield server
    await server.close()
    await asyncio.sleep(0)
    loop.set_exception_handler(None)
    assert server.refused == []
    assert seen == []


@pytest.fixture
def run(fake: FakeRtcServer) -> Callable[..., Any]:
    async def run(*listed: dict[str, Any], **kwargs: Any) -> RtcStationReport:
        listed = listed or (station_entry(),)
        found = devices(*listed)
        kwargs.setdefault("seconds", 0.3)
        kwargs.setdefault("ice_factory", fake.ice_factory)
        return await async_diagnose_station(
            found[0],
            found,
            user_id=SYNTHETIC.account_id,
            app_id=APP_ID,
            signaling_port=fake.port,
            **kwargs,
        )

    return run


#: The content key and IV every CALL of a run names (:func:`own_secrets`).
OWN_KEY, OWN_IV = "c" * 16, "c" * 12


@pytest.fixture
def own_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    """The client's CALLs name :data:`OWN_KEY` and :data:`OWN_IV`."""
    monkeypatch.setattr(RtcSignalingCrypto, "new_media_secret", lambda _self, n: "c" * n)


def secret_values() -> list[str]:
    """Every identifier and key of the synthetic run, as text."""
    values = [OWN_KEY, OWN_IV]
    for f in dataclasses.fields(SYNTHETIC):
        value = getattr(SYNTHETIC, f.name)
        if isinstance(value, bytes):
            value = value.decode()
        if isinstance(value, str):
            values.append(value)
    values += [NVR_SN, LICENSE, CONTACT, APP_ID, "127.0.0.1", TURN_USER, TURN_PASSWORD]
    values += [DEVICE_INFO.ice_ufrag, DEVICE_INFO.ice_pwd]
    values += [DEVICE_INFO.content_key, DEVICE_INFO.content_iv, "signal.example.com"]
    return sorted(set(values))


# ── pure parts ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("127.0.0.1", "loopback"),
        ("192.0.2.10", "private"),
        ("10.1.2.3", "private"),
        ("169.254.1.1", "link_local"),
        ("100.64.0.1", "shared"),
        ("8.8.8.8", "public"),
        ("8.8.8.8:3478", "public"),
        ("signal.example.com", "not_ip"),
        ("", "not_ip"),
    ],
)
def test_an_address_is_reported_as_its_class(text: str, expected: str) -> None:
    assert ip_class(text) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [("abcdef", "<did:6>"), ({"a": 1}, "<did:7>"), (None, "<did:0>"), (12, "<did:2>")],
)
def test_a_placeholder_keeps_the_field_name_and_length(value: object, expected: str) -> None:
    assert placeholder("did", value) == expected


def test_webrtc_only_stations_and_stations_with_a_routed_device_are_picked() -> None:
    hb3 = SYNTHETIC.station_sn
    routed_camera = "T8224" + SYNTHETIC.camera_sn[5:]
    plain = "T8025" + SYNTHETIC.station_sn[5:]
    found = devices(
        station_entry(),
        station_entry(hb3, main_sw_version="3.8.0.0"),
        camera_entry(routed_camera, hb3),
        station_entry(plain),
    )
    picked = {d.device_sn: reason for d, reason in rtc_stations(found)}
    assert picked == {NVR_SN: "station", hb3: "device"}


def test_a_named_station_is_picked_whatever_its_route() -> None:
    plain = "T8025" + SYNTHETIC.station_sn[5:]
    found = devices(station_entry(), station_entry(plain))
    assert [(d.device_sn, r) for d, r in rtc_stations(found, plain)] == [(plain, "asked")]
    assert [(d.device_sn, r) for d, r in rtc_stations(found, NVR_SN)] == [(NVR_SN, "station")]
    assert rtc_stations(found, "T8030P0000000000") == []


def test_the_inputs_name_what_is_present_and_how_each_device_is_routed() -> None:
    camera = "T8160" + SYNTHETIC.camera_sn[5:]
    found = devices(station_entry(), camera_entry(camera, NVR_SN, channel=3))
    inputs = diag.describe_inputs(found[0], found)
    assert inputs.outcome.status is StepStatus.OK
    assert inputs.present == {
        "p2p_did": True,
        "p2p_license": True,
        "signaling_servers": True,
        "webrtc_sdk_version": True,
        "main_sw_version": True,
    }
    assert (inputs.signaling_ipv4, inputs.signaling_domains) == (1, 1)
    assert (inputs.webrtc_sdk_version, inputs.main_sw_version) == (SDK, "1.3.0.0")
    assert inputs.webrtc_only is True
    assert inputs.kcp_type == 1  # T8N00 below SDK x.2: the single-stream framing
    assert [(d.product_code, d.channel, d.webrtc) for d in inputs.devices] == [("T8160", 3, True)]
    assert inputs.devices[0].serial == "T8160***7890"


def test_missing_inputs_fail_step_one_and_name_the_fields() -> None:
    found = devices(station_entry(p2p_license="", signaling_servers=["signal.example.com"]))
    inputs = diag.describe_inputs(found[0], found)
    assert inputs.outcome.status is StepStatus.FAILED
    assert inputs.missing == ("p2p_license", "signaling_servers")


# ── a run against the fake ───────────────────────────────────────────────────


async def test_a_full_run_records_every_step(fake: FakeRtcServer, run: Any) -> None:
    fake.transport_caps = 3
    fake.request_id = "synthetic-request"
    report = await run(probe_kinds=True)
    assert report.station == "T8N00***2345"
    assert report.inputs.outcome.status is StepStatus.OK
    login = report.login
    assert login.discover.status is StepStatus.OK
    assert login.login.status is StepStatus.OK
    assert login.server == "loopback"
    assert login.server_records == 1
    call = report.call
    assert call.outcome.status is StepStatus.OK
    assert call.transport_caps == 3
    assert call.transport == "kcp"
    assert call.client_flag == 0  # kcp_type 1 for this SDK
    assert call.request_id_present is True
    assert call.turn_present is True
    assert call.turn_keys == ("turn_addr", "turn_password", "turn_port", "turn_user")
    assert call.answer_keys == (
        "call_type",
        "eufy_p2p_type",
        "port",
        "request_id",
        "sdp_info",
        "transport_caps",
        "turn",
    )
    assert call.answer_values["transport_caps"] == 3
    assert (call.transport_caps, call.transport_caps_source) == (3, "json")
    assert call.answer_values["call_type"] == "scall"
    assert call.answer_values["request_id"] == "<request_id:17>"
    assert call.answer_values["sdp_info"].startswith("<sdp_info:")
    sdp = call.device_sdp
    assert sdp is not None
    assert (sdp.length, sdp.flag_byte, sdp.ufrag_len, sdp.pwd_len) == (86, 1, 5, 23)
    assert (sdp.key_len, sdp.iv_len) == (16, 12)
    assert (sdp.audio_ssrc_present, sdp.video_ssrc_present) == (True, True)
    assert report.ice.outcome.status is StepStatus.OK
    assert report.ice.local_types == {"host": 1}
    assert report.ice.remote_types == {"host": 1}
    assert report.ice.selected == ("host", "host")
    channel = report.data_channel
    assert channel.outcome.status is StepStatus.OK
    assert channel.kcp_type == 2  # the device's answer says prefixed
    assert [p.kind for p in report.probes.kinds] == [1, 3, 4]
    assert all(p.outcome.status is StepStatus.OK for p in report.probes.kinds)
    assert all(p.codes == (100, 200) for p in report.probes.kinds)
    assert report.probes.login.status is StepStatus.OK


def test_the_recording_ice_passes_on_the_counts_of_the_connection_it_wraps() -> None:
    counts = IceLinkCounts(checks_sent=3)
    for inner, read in ((SimpleNamespace(link_counts=lambda: counts), counts), (object(), None)):
        recording = diag._RecordingIce(cast(Any, inner), cast(Any, None))
        assert link_counts_of(recording) is read


@pytest.mark.parametrize("holds", [True, False], ids=["holds-its-relay", "cannot-hold-it"])
async def test_the_recording_ice_notes_a_held_relay_when_it_goes_out(holds: bool) -> None:
    host, relay = "candidate:1 typ host", "candidate:2 typ relay"
    takers: list[Any] = []

    async def gather(**_kw: Any) -> list[str]:
        return [host] if holds else [host, relay]

    inner = SimpleNamespace(gather=gather)
    if holds:
        inner.on_relay_candidate = takers.append
    run = SimpleNamespace(local_candidates=[])
    recording = diag._RecordingIce(cast(Any, inner), cast(Any, run))
    taken: list[str] = []
    hold_relay(recording, taken.extend)
    await recording.gather(local_ufrag="", local_pwd="", turn=None)
    assert run.local_candidates == ([host] if holds else [host, relay])
    for release in takers:
        release([relay])
    assert (run.local_candidates, taken) == ([host, relay], [relay] if holds else [])


@pytest.mark.usefixtures("own_secrets")
async def test_the_report_carries_no_synthetic_identifier(fake: FakeRtcServer, run: Any) -> None:
    fake.request_id = "synthetic-request"
    fake.turn = TURN | {"turn_user": TURN_USER, "turn_password": TURN_PASSWORD}
    fake.unasked = [(DataMsgType.NOTIFY, encode_frame(0x0473, b"payload-bytes", bytes(6)))]
    report = await run(probe_kinds=True)
    text = json.dumps(report.as_dict())
    assert fake.call_info is not None
    own = [fake.call_info.ice_ufrag, fake.call_info.ice_pwd]
    leaked = [v for v in secret_values() + own if v and v in text]
    assert leaked == []
    assert b"payload-bytes".hex() not in text
    secrets = json.dumps(report.secrets_dict())
    for value in (NVR_SN, SYNTHETIC.did, LICENSE, CONTACT, "127.0.0.1", TURN_PASSWORD):
        assert value in secrets
    assert b"payload-bytes".hex() in secrets


async def test_the_secrets_keep_an_answer_nested_to_the_parsers_bound(
    fake: FakeRtcServer, run: Any
) -> None:
    """The secrets copy is the report's own data: an answer the client parsed at the depth
    bound is copied whole, one level deeper inside the secrets."""
    fake.answer_extra = {"nested": nested_lists(MAX_JSON_DEPTH - 1)}
    report = await run(probe_kinds=False)
    assert report.call.outcome.status is StepStatus.OK
    assert report.secrets_dict()["answer"]["nested"] == nested_lists(MAX_JSON_DEPTH - 1)


async def test_the_secrets_copy_is_json_ready_and_detached(fake: FakeRtcServer, run: Any) -> None:
    inner = {"k": [1, (2, b"\x01")], 3: None}
    report = dataclasses.replace(await run(), secrets={"answer": inner, "when": 1.5})
    copy = report.secrets_dict()
    assert copy == {"answer": {"k": [1, [2, "b'\\x01'"]], "3": None}, "when": 1.5}
    copy["answer"]["k"].append(9)
    assert inner["k"] == [1, (2, b"\x01")]
    assert json.loads(json.dumps(copy)) == copy


async def test_a_run_sends_only_the_allowed_messages(fake: FakeRtcServer, run: Any) -> None:
    fake.unasked = [(DataMsgType.NOTIFY, encode_frame(0x0473, b"x", bytes(6)))]
    await run(probe_kinds=False)
    allowed = {
        MessageType.DISCOVER,
        MessageType.LOGIN,
        MessageType.MESSAGE,
        MessageType.CALL,
        MessageType.ACK,
        MessageType.INFO,
        MessageType.HANGUP,
        MessageType.REPORT,
    }
    assert set(fake.kinds()) <= allowed
    assert fake.call_kinds() == [CallKind.PRIV1]
    assert fake.device_channels  # the data channel was up
    assert fake.device_received == []  # nothing but heartbeats was sent on it
    assert fake.heartbeats


async def test_the_fake_records_what_its_data_channel_receives(fake: FakeRtcServer) -> None:
    """The control for the no-write check: a message the client sends is recorded."""
    session = RtcSession(
        rtc_config(),
        ice_factory=fake.ice_factory,
        signaling_port=fake.port,
    )
    try:
        await session.start()
        assert session.data_channel is not None
        await session.data_channel.send_message(b"sent")
        async with asyncio.timeout(3):
            while not fake.device_received:
                await asyncio.sleep(0.01)
        assert [m.payload for m in fake.device_received] == [b"sent"]
    finally:
        await session.close()


async def test_probe_kinds_add_only_calls_of_kinds_1_3_4(fake: FakeRtcServer, run: Any) -> None:
    await run(probe_kinds=True)
    assert fake.call_kinds() == [CallKind.PRIV1, 1, 3, 4]
    assert fake.device_received == []


@needs_second_loopback
async def test_the_probes_log_in_where_the_failover_led(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(servers_mod, "NOREPLY_WAITS", (0.1, 0.1, 0.1))
    monkeypatch.setattr(servers_mod, "ALIVE_WINDOW", 0.1)
    second = await FakeRtcServer().start("127.0.0.2", fake.port)
    try:
        fake.saddrs = ["127.0.0.2"]
        fake.call_reply = "silent"
        report = await run(probe_kinds=True, ice_factory=second.ice_factory)
        assert report.probes.login.status is StepStatus.OK
        assert second.call_kinds() == [CallKind.PRIV1, 1, 3, 4]
        assert fake.call_kinds() == [CallKind.PRIV1]
    finally:
        await second.close()


async def test_unasked_frames_are_recorded_without_their_payload(
    fake: FakeRtcServer, run: Any
) -> None:
    subheader = bytes([9, 0, 3, 12, 0, 1])
    fake.heartbeat_every = None
    fake.unasked = [
        (DataMsgType.HEARTBEAT, encode_frame(0x0473, b"", bytes(6))),
        (DataMsgType.NOTIFY, encode_frame(0x0514, b"\x01" * 40, subheader)),
        (DataMsgType.COMMAND, b"not an xzyh frame"),
    ]
    report = await run()
    channel = report.data_channel
    assert channel.heartbeats == 1
    assert channel.messages == 3
    assert channel.header_lens == (LINK_HEADER_LEN,)
    frames = [(f.link_type, f.xzyh_type, f.length, f.subheader, f.channel) for f in channel.frames]
    assert frames == [
        (DataMsgType.NOTIFY, 0x0514, 40, subheader.hex(), 3),
        (DataMsgType.COMMAND, None, 17, None, None),
    ]


async def test_datagrams_the_channel_could_not_read_are_counted(
    fake: FakeRtcServer, run: Any
) -> None:
    async def stray() -> None:
        while not fake.device_channels:
            await asyncio.sleep(0.005)
        segment = struct.pack("<IBBHIIII", 9, 81, 0, 128, 0, 0, 0, 0)
        for _ in range(2):
            await fake.device_channels[0]._transport.send(encode_kcp_prefix(segment, conv=9))

    report, _ = await asyncio.gather(run(), stray())
    assert report.data_channel.refused == 2


async def test_answers_to_the_clients_heartbeats_are_counted_apart(
    fake: FakeRtcServer, run: Any
) -> None:
    """They fill no place in the frame list; the same frame type as a NOTIFY stays a frame."""
    answer = encode_frame(0x0473, bytes(8), bytes(6))
    fake.heartbeat_every = None
    fake.unasked = [
        (DataMsgType.COMMAND, answer),
        (DataMsgType.COMMAND, answer),
        (DataMsgType.HEARTBEAT, answer),
        (DataMsgType.NOTIFY, answer),
    ]
    channel = (await run()).data_channel
    assert (channel.messages, channel.heartbeats, channel.heartbeat_answers) == (4, 1, 2)
    assert [f.link_type for f in channel.frames] == [DataMsgType.NOTIFY]


async def test_a_frame_spread_over_messages_is_read_whole(fake: FakeRtcServer, run: Any) -> None:
    """Each message keeps its record; the guard mode and the clear or sealed form are read
    from the whole frame, also one that starts behind an answer to a heartbeat."""
    beat = encode_frame(0x0473, b"", bytes(6))
    named = encode_frame(1224, b"\x01" * 40, bytes([10, 0, 0xFF, 1, 0, 0]))
    fake.heartbeat_every = None  # the station's four messages alone
    fake.unasked = [
        (DataMsgType.NOTIFY, named[:9]),
        (DataMsgType.NOTIFY, named[9:]),
        (DataMsgType.COMMAND, beat + named[:20]),
        (DataMsgType.COMMAND, named[20:]),
    ]
    channel = (await run()).data_channel
    assert channel.guard_mode_at is not None
    assert (channel.sealed_opened, channel.sealed_unread) == (0, 2)
    assert (channel.messages, channel.heartbeat_answers) == (4, 1)
    assert [(f.link_type, f.xzyh_type) for f in channel.frames] == [
        (DataMsgType.NOTIFY, None),
        (DataMsgType.NOTIFY, None),
        (DataMsgType.COMMAND, None),
    ]


async def test_the_older_link_header_is_recorded(fake: FakeRtcServer, run: Any) -> None:
    fake.device_info = dataclasses.replace(DEVICE_INFO, data_channel=False)
    fake.unasked = [(DataMsgType.NOTIFY, encode_frame(0x0514, b"x", bytes(6)))]
    report = await run()
    assert (report.data_channel.kcp_type, report.data_channel.header_lens) == (
        1,
        (LINK_HEADER_LEN_OLD,),
    )
    assert fake.heartbeats


async def test_frames_beyond_the_cap_are_counted(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(diag, "MAX_FRAMES", 2)
    fake.heartbeat_every = None
    fake.unasked = [(DataMsgType.NOTIFY, encode_frame(0x0514, b"x", bytes(6)))] * 3
    report = await run()
    assert len(report.data_channel.frames) == 2
    assert report.data_channel.frames_dropped == 1
    assert report.data_channel.messages == 3


async def test_a_busy_call_fails_step_three_and_skips_ice_and_the_channel(
    fake: FakeRtcServer, run: Any
) -> None:
    fake.call_reply = "busy"
    report = await run(probe_kinds=True)
    assert report.login.login.status is StepStatus.OK
    assert report.call.outcome.status is StepStatus.FAILED
    assert (report.call.outcome.error, report.call.outcome.code) == ("CallRefusedError", 486)
    assert report.ice.outcome.status is StepStatus.SKIPPED
    assert report.ice.outcome.reason == "call failed"
    assert report.data_channel.outcome.status is StepStatus.SKIPPED
    # The probes still run: they need only a login.
    assert report.probes.login.status is StepStatus.OK
    assert [p.codes for p in report.probes.kinds] == [(486,)] * 3


async def test_a_refused_login_fails_step_two_and_skips_the_rest(
    fake: FakeRtcServer, run: Any
) -> None:
    fake.refuse_login = True
    report = await run(probe_kinds=True)
    assert report.login.discover.status is StepStatus.OK
    assert report.login.login.status is StepStatus.FAILED
    assert report.login.login.error == "SignalingError"
    assert report.call.outcome.status is StepStatus.SKIPPED
    assert report.call.outcome.reason == "login failed"
    assert report.probes.login.status is StepStatus.SKIPPED


async def test_per_kind_replies_are_recorded(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(diag, "PROBE_TIMEOUT", 0.3)
    fake.kind_replies = {1: "busy", 3: "silent", 4: "hangup"}
    async with asyncio.timeout(3):
        report = await run(probe_kinds=True)
    probes = {p.kind: p for p in report.probes.kinds}
    assert probes[1].codes == (486,)
    assert probes[3].outcome.status is StepStatus.TIMEOUT
    assert probes[3].codes == ()
    assert probes[4].codes == (100,)
    assert probes[4].hung_up is True


async def test_an_unreadable_answer_fails_step_three_with_its_keys_recorded(
    fake: FakeRtcServer, run: Any
) -> None:
    fake.answer_extra = {"sdp_info": "AAAA"}
    report = await run()
    assert report.call.outcome.status is StepStatus.FAILED
    assert report.call.outcome.error == "ProtocolError"
    assert "sdp_info" in report.call.answer_keys
    assert report.call.device_sdp is None
    assert report.ice.outcome.status is StepStatus.SKIPPED
    # no parsed answer, no caps: the session reads none either (pbsdp still listed)
    assert (report.call.transport_caps, report.call.transport_caps_source) == (None, "none")
    assert report.call.transport is None
    assert (report.call.answer_sdp_key, report.call.answer_sdp_iv) == (None, None)


@pytest.mark.parametrize(
    ("echo_key", "echo_iv", "states"),
    [(True, False, ("repeated", "differs")), (False, True, ("differs", "repeated"))],
)
async def test_the_report_says_whether_the_answer_repeats_the_clients_key_and_iv(
    fake: FakeRtcServer, run: Any, *, echo_key: bool, echo_iv: bool, states: tuple[str, str]
) -> None:
    fake.echo_key, fake.echo_iv = echo_key, echo_iv
    call = (await run()).as_dict()["call"]
    assert (call["answer_sdp_key"], call["answer_sdp_iv"]) == states


async def test_an_answer_whose_crypto_key_is_no_utf_8_text_fails_step_three(
    fake: FakeRtcServer, run: Any
) -> None:
    fake.answer_extra = {"crypto_key": "\ud800" + "k" * 16}
    report = await run()
    assert report.call.outcome.status is StepStatus.FAILED
    assert report.call.outcome.error == "ProtocolError"
    assert report.ice.outcome.status is StepStatus.SKIPPED


async def test_the_caps_are_the_parsed_answers(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    parse = session_mod.CallAnswer.parse.__func__  # type: ignore[attr-defined]

    def parse_as_5(
        cls: type[session_mod.CallAnswer], /, payload: Any, **kwargs: Any
    ) -> session_mod.CallAnswer:
        parsed: session_mod.CallAnswer = parse(cls, payload, **kwargs)
        return dataclasses.replace(parsed, transport_caps=5)

    monkeypatch.setattr(session_mod.CallAnswer, "parse", classmethod(parse_as_5))
    fake.pbsdp = PBSDP_CAPS_3
    report = await run()
    call = report.call
    assert (call.transport_caps, call.transport_caps_source) == (5, "pbsdp")
    assert (call.pbsdp_decoded, call.pbsdp_fields) == (True, (1, 3))  # listing: read_pbsdp


async def test_a_probe_cut_by_the_run_bound_is_a_timeout_and_the_rest_skipped(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(diag, "station_budget", lambda seconds, probes: 1.0)
    monkeypatch.setattr(diag, "PROBE_TIMEOUT", 5.0)
    fake.kind_replies = {1: "silent"}
    report = await run(seconds=0.2, probe_kinds=True)
    statuses = [(p.kind, p.outcome.status, p.outcome.reason) for p in report.probes.kinds]
    assert statuses == [
        (1, StepStatus.TIMEOUT, None),
        (3, StepStatus.SKIPPED, "run timed out"),
        (4, StepStatus.SKIPPED, "run timed out"),
    ]
    assert report.data_channel.outcome.status is StepStatus.OK


async def test_the_run_bound_during_the_probe_login_is_a_probe_timeout(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(diag, "station_budget", lambda seconds, probes: 1.5)

    async def drop_later_logins() -> None:
        while not fake.device_channels:
            await asyncio.sleep(0.01)
        fake.drop_logins = 1000

    task = asyncio.create_task(drop_later_logins())
    report = await run(seconds=0.2, probe_kinds=True)
    await task
    assert report.data_channel.outcome.status is StepStatus.OK
    assert report.probes.login.status is StepStatus.TIMEOUT
    assert [(p.kind, p.outcome.status, p.outcome.reason) for p in report.probes.kinds] == [
        (k, StepStatus.SKIPPED, "run timed out") for k in (1, 3, 4)
    ]


async def test_a_refused_probe_login_skips_the_kinds_as_login_failed(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Refused(client_mod.SignalingClient):
        async def switch_server(self, address: str) -> None:
            raise CommunicationError("refused")

    monkeypatch.setattr(diag, "SignalingClient", Refused)
    report = await run(seconds=0.2, probe_kinds=True)
    assert report.data_channel.outcome.status is StepStatus.OK
    assert report.probes.login.status is StepStatus.FAILED
    assert [(p.kind, p.outcome.status, p.outcome.reason) for p in report.probes.kinds] == [
        (k, StepStatus.SKIPPED, "login failed") for k in (1, 3, 4)
    ]


async def test_the_run_bound_during_the_close_is_the_closes_timeout(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(diag, "station_budget", lambda seconds, probes: 1.0)
    close = RtcSession.close

    async def held_close(self: RtcSession) -> None:
        await asyncio.sleep(1.1)  # past the run's bound: a slow TURN release, say
        await close(self)

    monkeypatch.setattr(RtcSession, "close", held_close)
    report = await run(seconds=0.2, probe_kinds=True)
    assert report.data_channel.outcome.status is StepStatus.OK
    assert report.close.status is StepStatus.TIMEOUT
    assert report.close.reason == "run timed out while closing"
    assert report.close.seconds is not None
    assert report.close.seconds > 0.3
    assert report.probes.login == diag.StepOutcome(
        StepStatus.SKIPPED, reason="run timed out while closing"
    )
    assert fake.call_kinds() == [CallKind.PRIV1]


async def test_the_run_bound_during_the_probe_clients_close_keeps_the_probes(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(diag, "station_budget", lambda seconds, probes: 2.5)

    class HeldClose(client_mod.SignalingClient):
        async def close(self) -> None:
            await asyncio.sleep(2.6)  # held past the run's bound
            await super().close()

    monkeypatch.setattr(diag, "SignalingClient", HeldClose)
    report = await run(seconds=0.2, probe_kinds=True)
    assert report.data_channel.outcome.status is StepStatus.OK
    assert report.close.status is StepStatus.OK
    assert report.probes.login.status is StepStatus.OK
    assert [p.kind for p in report.probes.kinds] == [1, 3, 4]
    assert all(p.outcome.status is StepStatus.OK for p in report.probes.kinds)


async def test_the_close_after_the_watch_is_recorded(fake: FakeRtcServer, run: Any) -> None:
    report = await run()
    assert report.close.status is StepStatus.OK
    assert report.as_dict()["close"]["status"] == "ok"


async def test_ice_that_never_connects_is_a_step_four_failure(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "ICE_TIMEOUT", 0.2)
    fake.ice_connects = False
    report = await run()
    assert report.call.outcome.status is StepStatus.OK
    assert report.ice.outcome.status is StepStatus.FAILED
    assert report.ice.outcome.error == "DeviceTimeoutError"
    assert report.ice.local_types == {"host": 1}
    assert report.data_channel.outcome.status is StepStatus.SKIPPED


async def test_the_first_start_bound_is_a_step_result(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "START_TIMEOUT", 0.3)
    fake.call_reply = "silent"
    report = await run()
    assert report.call.outcome.status is StepStatus.FAILED
    assert report.call.outcome.error == "DeviceTimeoutError"
    assert report.ice.outcome.status is StepStatus.SKIPPED


async def test_the_whole_run_is_bounded(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(diag, "station_budget", lambda seconds, probes: 0.4)
    fake.call_reply = "silent"
    loop = asyncio.get_running_loop()
    began = loop.time()
    report = await run()
    assert loop.time() - began < 2.0
    assert report.call.outcome.status is StepStatus.TIMEOUT
    assert report.ice.outcome.status is StepStatus.SKIPPED


def all_outcomes(report: RtcStationReport) -> list[diag.StepOutcome]:
    login, probes = report.login, report.probes
    found = [report.inputs.outcome, login.discover, login.login, report.call.outcome]
    found += [report.ice.outcome, report.data_channel.outcome, probes.login]
    return found + [p.outcome for p in probes.kinds]


async def test_a_loss_during_the_probes_never_reconnects(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(diag, "PROBE_TIMEOUT", 2.0)
    fake.kind_replies = {1: "silent"}

    async def break_during_probe() -> None:
        while 1 not in fake.call_kinds():
            await asyncio.sleep(0.01)
        await fake.break_link()
        await asyncio.sleep(2.0)  # past the session's reconnect wait

    task = asyncio.create_task(break_during_probe())
    report = await run(seconds=0.2, probe_kinds=True)
    await task
    assert fake.call_kinds() == [CallKind.PRIV1, 1, 3, 4]
    assert report.login.server_records == 1
    assert report.data_channel.outcome.status is StepStatus.OK
    assert all(o.seconds is None or o.seconds >= 0 for o in all_outcomes(report))


def test_steps_reported_after_the_first_link_are_ignored() -> None:
    loop = asyncio.new_event_loop()
    try:
        clock = iter([1.0, 2.0, 3.0, 4.0, 5.0, 6.0])
        loop.time = lambda: next(clock)  # type: ignore[method-assign]
        state = diag._Run(rtc_config(), loop, {})
        state.on_step(ConnectStep.DISCOVER, None)  # 1.0
        state.on_step(ConnectStep.LOGIN, None)  # 2.0: discover ends
        state.on_step(ConnectStep.CALL, None)  # 3.0: login ends
        state.on_step(ConnectStep.LOGIN, None)  # a reconnect's login: ignored
        assert state.outcome("login") == diag.StepOutcome(StepStatus.OK, 1.0)
        assert state.current == "call"
        first, later = (Call(CallKind.PRIV1, 0, "", n, n, True) for n in (1, 2))
        state.on_step(ConnectStep.ANSWER, first)
        state.on_step(ConnectStep.ANSWER, later)  # a reconnect's answer: ignored
        assert state.call is first
    finally:
        loop.close()


async def test_the_watch_is_capped(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(diag, "MAX_WATCH", 0.2)
    async with asyncio.timeout(3):
        report = await run(seconds=100.0)
    assert report.data_channel.watched < 1.0


@pytest.mark.parametrize(
    ("key", "value", "kept"),
    [
        ("srflx", "8.8.8.8:4000", "public"),
        ("addr", "10.0.0.2", "private"),
        ("transport_caps", True, "<transport_caps:4>"),
        ("call_type", "x" * 33, "<call_type:33>"),
        ("call_type", "a b", "<call_type:3>"),
        ("call_type", "scall", "scall"),
        ("call_type", "cmd", "cmd"),
        ("eufy_p2p_type", "priv1", "priv1"),
        ("eufy_p2p_type", "channel_p2p", "channel_p2p"),
        ("call_type", "volunteer.synthetic", "<call_type:19>"),  # short text, not a known value
        ("eufy_p2p_type", "scall", "<eufy_p2p_type:5>"),  # another key's value
        ("port", 5062, 5062),
        ("ftv", 20, 20),
        ("token", "abc", "<token:3>"),
    ],
)
def test_answer_values_keep_only_allowed_short_values(
    key: str, value: object, kept: object
) -> None:
    assert diag._answer_value(key, value) == kept


def test_answer_key_names_are_bounded() -> None:
    names = diag._key_names({f"{'k' * 50}{i:03d}": i for i in range(100)})
    assert len(names) == diag.MAX_ANSWER_KEYS
    assert set(names) == {"<key:53>"}
    longest = "k" * diag.MAX_KEY_LEN
    assert diag._key_names({longest: 1, longest + "k": 1}) == (f"<key:{len(longest) + 1}>", longest)


def test_the_budget_covers_the_session_bound_the_watch_and_the_probes() -> None:
    assert diag.station_budget(60, probes=False) > session_mod.START_TIMEOUT + 60
    assert diag.station_budget(60, probes=True) > (
        session_mod.START_TIMEOUT + 60 + len(diag.PROBE_KINDS) * diag.PROBE_TIMEOUT
    )


async def test_a_lost_link_ends_the_watch_without_a_second_connect(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A slow first probe keeps the run going past the session's reconnect wait.
    monkeypatch.setattr(diag, "PROBE_TIMEOUT", 2.0)
    fake.kind_replies = {1: "silent"}

    async def hang_up_soon() -> None:
        while not fake.device_channels:
            await asyncio.sleep(0.01)
        fake.hang_up()

    task = asyncio.create_task(hang_up_soon())
    report = await run(seconds=5.0, probe_kinds=True)
    await task
    channel = report.data_channel
    assert channel.outcome.status is StepStatus.FAILED
    assert channel.ended == "SignalingError"
    assert channel.watched < 0.9  # noticed before the session's 1 s loss wait ends
    assert fake.call_kinds() == [CallKind.PRIV1, 1, 3, 4]  # no reconnect


async def test_a_link_gone_before_the_watch_is_the_steps_failure(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # lost between start() and the watch: the session has already dropped the channel
    monkeypatch.setattr(RtcSession, "data_channel", property(lambda self: None))
    report = await run()
    channel = report.data_channel
    assert channel.outcome.status is StepStatus.FAILED
    assert channel.ended == "CommunicationError"
    assert fake.call_kinds() == [CallKind.PRIV1]


OWN = ("RtcSession.", "SignalingClient.", "KcpDataChannel.", "IceTransport.", "_close")


def own_tasks(fake: FakeRtcServer) -> list[asyncio.Task[Any]]:
    """Unfinished tasks of the client's code (the fake station's channels excluded)."""
    left = []
    for task in asyncio.all_tasks():
        coro: Any = task.get_coro()
        frame = getattr(coro, "cr_frame", None)
        owner = frame.f_locals.get("self") if frame is not None else None
        if any(owner is channel for channel in fake.device_channels):
            continue
        name = getattr(coro, "__qualname__", "")
        if not task.done() and (name.startswith(OWN) or "_close" in name):
            left.append(task)
    return left


@pytest.mark.parametrize("phase", ["call", "watch", "probe"])
@pytest.mark.parametrize("cancels", [1, 2])
async def test_a_cancelled_run_raises_and_leaves_nothing(
    fake: FakeRtcServer,
    run: Any,
    monkeypatch: pytest.MonkeyPatch,
    phase: str,
    cancels: int,
) -> None:
    monkeypatch.setattr(diag, "PROBE_TIMEOUT", 5.0)
    if phase == "call":
        fake.call_reply = "silent"
    fake.kind_replies = {1: "silent"}
    reached: Callable[[], bool] = {
        "call": lambda: fake.call_kinds() == [CallKind.PRIV1],
        "watch": lambda: bool(fake.device_channels),
        "probe": lambda: fake.call_kinds() == [CallKind.PRIV1, 1],
    }[phase]
    task = asyncio.create_task(run(seconds=0.3 if phase == "probe" else 5.0, probe_kinds=True))
    async with asyncio.timeout(5):
        while not reached():
            await asyncio.sleep(0.01)
    for _ in range(cancels):
        task.cancel()
        await asyncio.sleep(0)
    with pytest.raises(asyncio.CancelledError):
        async with asyncio.timeout(5):
            await task
    assert own_tasks(fake) == []


async def test_missing_inputs_skip_every_network_step(fake: FakeRtcServer, run: Any) -> None:
    report = await run(station_entry(p2p_did=""), probe_kinds=True)
    assert report.inputs.outcome.status is StepStatus.FAILED
    for outcome in (report.login.login, report.call.outcome, report.probes.login):
        assert outcome.status is StepStatus.SKIPPED
        assert outcome.reason == "inputs failed"
    assert fake.received == []


async def test_without_the_extra_the_run_raises_before_any_socket(
    fake: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing() -> None:
        raise MissingDependencyError("the WebRTC transport", extra="rtc")

    monkeypatch.setattr(diag, "require_aioice", missing)
    found = devices(station_entry())
    with pytest.raises(MissingDependencyError):
        await async_diagnose_station(
            found[0], found, user_id=SYNTHETIC.account_id, app_id=APP_ID, seconds=0.1
        )
    assert fake.received == []


#: A ``pbsdp`` message {1: 1, 3: {16: 3}}: tag 0x08 (field 1 varint), tag 0x1a (field 3
#: bytes) of 3 bytes: tag 0x80 0x01 (field 16 varint), value 3.
PBSDP_CAPS_3 = base64.b64encode(bytes([0x08, 0x01, 0x1A, 0x03, 0x80, 0x01, 0x03])).decode()


@pytest.mark.parametrize(
    ("pbsdp", "json_caps", "caps", "source", "decoded", "fields"),
    [
        (PBSDP_CAPS_3, 1, 3, "pbsdp", True, (1, 3)),  # pbsdp wins over the JSON key
        (base64.b64encode(struct.pack("<BB", 0x10, 3)).decode(), 3, 0, "pbsdp", True, (2,)),
        ("not base64!", 3, 0, "pbsdp", False, ()),  # undecodable: 0, never the JSON key
        ("", 1, 1, "json", None, ()),  # empty pbsdp: the JSON key
        (None, 3, 3, "json", None, ()),
        (None, None, None, "none", None, ()),
    ],
)
async def test_transport_caps_come_from_pbsdp_else_the_json_key(  # noqa: PLR0917
    fake: FakeRtcServer,
    run: Any,
    pbsdp: str | None,
    json_caps: int | None,
    caps: int | None,
    source: str,
    decoded: bool | None,
    fields: tuple[int, ...],
) -> None:
    fake.pbsdp = pbsdp
    fake.transport_caps = json_caps
    report = await run()
    call = report.call
    assert (call.transport_caps, call.transport_caps_source) == (caps, source)
    assert (call.pbsdp_decoded, call.pbsdp_fields) == (decoded, fields)
    assert call.transport == "kcp"
    if pbsdp:
        assert call.pbsdp_len == len(pbsdp)
        assert call.answer_values["pbsdp"] == f"<pbsdp:{len(pbsdp)}>"


def test_the_sdp_unit_fields_are_recorded() -> None:
    reading = read_pbsdp(PBSDP_CAPS_3)
    assert reading is not None
    assert reading.sdp_fields == (16,)


def guard_mode_frame(sealed: bool, key: str = OWN_KEY) -> bytes:
    """A PARAM_NOTIFY frame naming param 1224, clear or sealed under ``key`` as a station
    seals it."""
    body = json.dumps({"params": [{"param_type": "1224", "param_value": "1"}]}).encode()
    if not sealed:
        return encode_frame(0x044F, body, bytes(6))
    iv = bytes(range(12))
    sealed_body = AESGCM(key.encode()[:16]).encrypt(iv, body, b"eufy security")
    payload = sealed_body[-16:] + iv + sealed_body[:-16]  # tag | iv | ciphertext
    return encode_frame(0x044F, payload, bytes([10, 0, 0, 0, 0, 0]))


@pytest.mark.usefixtures("own_secrets")
@pytest.mark.parametrize("sealed", [False, True])
async def test_the_first_frame_naming_the_guard_mode_param_is_timed(
    fake: FakeRtcServer, run: Any, sealed: bool
) -> None:
    other = encode_frame(0x044F, json.dumps({"params": []}).encode(), bytes(6))
    fake.unasked = [(DataMsgType.NOTIFY, other), (DataMsgType.NOTIFY, guard_mode_frame(sealed))]
    report = await run()
    channel = report.data_channel
    assert channel.guard_mode_at is not None
    assert 0 <= channel.guard_mode_at < 0.3
    assert (channel.sealed_opened, channel.sealed_unread) == ((1, 0) if sealed else (0, 0))
    assert "1224" not in json.dumps(report.as_dict()["data_channel"]["frames"])


@pytest.mark.parametrize(
    "frame",
    [
        encode_frame(1224, b"", bytes(6)),  # the frame's own type
        encode_frame(0x044F, json.dumps({"commandType": 1224}).encode(), bytes(6)),
        encode_frame(0x044F, json.dumps({"a": [{"b": {"param_type": 1224}}]}).encode(), bytes(6)),
    ],
)
async def test_a_frame_names_the_guard_mode_by_type_or_json_field(
    fake: FakeRtcServer, run: Any, frame: bytes
) -> None:
    fake.unasked = [(DataMsgType.NOTIFY, frame)]
    report = await run()
    assert report.data_channel.guard_mode_at is not None


async def test_only_the_first_guard_mode_frame_is_timed(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    times = iter([0.5, 1.5])
    monkeypatch.setattr(diag, "_frame_time", lambda began, now: next(times))
    fake.unasked = [(DataMsgType.NOTIFY, guard_mode_frame(False))] * 2
    report = await run()
    assert report.data_channel.guard_mode_at == 0.5


@pytest.mark.usefixtures("own_secrets")
@pytest.mark.parametrize(
    ("crypto_key", "sealed_under", "opened"),
    [
        ("q" * 16, "q" * 16, (1, 0)),
        ("", "q" * 16, (0, 1)),
        ("", OWN_KEY, (1, 0)),
        ("", DEVICE_INFO.content_key, (0, 1)),
    ],
    ids=["crypto-key", "empty-crypto-key", "own", "the-answers-sdp-key"],
)
async def test_a_sealed_frame_opens_under_the_calls_key(
    fake: FakeRtcServer, run: Any, crypto_key: str, sealed_under: str, opened: tuple[int, int]
) -> None:
    """A non-empty ``crypto_key`` is the key a sealed frame opens with, else the client's
    own; the answer's ``sdp_info`` names another key here, which opens nothing."""
    fake.crypto_key = crypto_key
    fake.echo_key = False
    fake.unasked = [(DataMsgType.NOTIFY, guard_mode_frame(True, key=sealed_under))]
    report = await run()
    channel = report.data_channel
    assert (channel.sealed_opened, channel.sealed_unread) == opened


async def test_a_sealed_guard_mode_frame_counts_by_its_clear_type(
    fake: FakeRtcServer, run: Any
) -> None:
    sealed = encode_frame(1224, bytes(40), bytes([10, 0, 0, 0, 0, 0]))  # body does not open
    fake.unasked = [(DataMsgType.NOTIFY, sealed)]
    report = await run()
    channel = report.data_channel
    assert (channel.sealed_opened, channel.sealed_unread) == (0, 1)
    assert channel.guard_mode_at is not None


async def test_a_sealed_frame_that_does_not_open_is_counted(fake: FakeRtcServer, run: Any) -> None:
    junk = encode_frame(0x044F, bytes(40), bytes([10, 0, 0, 0, 0, 0]))
    fake.unasked = [(DataMsgType.NOTIFY, junk)]
    report = await run()
    channel = report.data_channel
    assert (channel.sealed_opened, channel.sealed_unread, channel.guard_mode_at) == (0, 1, None)


async def test_without_a_guard_mode_frame_none_is_timed(fake: FakeRtcServer, run: Any) -> None:
    fake.unasked = [(DataMsgType.NOTIFY, encode_frame(0x0514, b"x", bytes(6)))]
    report = await run()
    assert report.data_channel.guard_mode_at is None


@pytest.mark.parametrize(
    ("key", "kept"),
    [
        ("transport_caps", True),
        ("eufy_p2p_type", True),  # a known answer key keeps its digit
        ("p2p_did", False),
        ("T8N00ABCDEF12345", False),
        ("deadbeef01", False),
        ("ssid\n", False),  # a trailing newline is no plain name
    ],
)
def test_only_plain_key_names_are_kept(key: str, kept: bool) -> None:
    names = diag._key_names({key: 1})
    assert names == ((key,) if kept else (f"<key:{len(key)}>",))


@pytest.mark.parametrize(
    ("key", "value", "expected"),
    [
        ("port", "SyntheticWifiNet", "<port:16>"),
        ("transport_caps", "3", "<transport_caps:1>"),
        ("ftv", "20", "<ftv:2>"),
        ("call_type", 5, "<call_type:1>"),
    ],
)
def test_numbers_and_type_names_are_kept_only_in_their_own_type(
    key: str, value: object, expected: str
) -> None:
    assert diag._answer_value(key, value) == expected


async def test_an_answer_key_that_is_no_plain_name_is_not_kept(
    fake: FakeRtcServer, run: Any
) -> None:
    fake.answer_extra = {"T8N00ABCDEF12345": "x", "port": "SyntheticWifiNet"}
    report = await run()
    text = json.dumps(report.as_dict())
    assert "T8N00ABCDEF12345" not in text
    assert "SyntheticWifiNet" not in text
    assert "<key:16>" in report.call.answer_keys


class _BrokenIce:
    """An ICE agent whose connect fails with an error that is no library error."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def connect(self, *, remote_ufrag: str, remote_pwd: str) -> None:
        raise _CodedError("an ICE library failure naming 192.0.2.10")


class _CodedError(RuntimeError):
    code = 7  # not a library error: its code is not kept


async def test_an_error_of_another_library_is_the_steps_failure(
    fake: FakeRtcServer, run: Any
) -> None:
    report = await run(ice_factory=lambda: _BrokenIce(fake.ice_factory()), probe_kinds=True)
    assert report.ice.outcome.status is StepStatus.FAILED
    assert (report.ice.outcome.error, report.ice.outcome.code) == ("_CodedError", None)
    assert "192.0.2.10" not in json.dumps(report.as_dict())
    assert "192.0.2.10" in json.dumps(report.secrets_dict())
    assert report.probes.login.status is StepStatus.OK  # the next steps still run


async def test_a_session_close_that_fails_is_logged_at_debug_not_left_unread(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The run's closing of its session is not raised when it fails; the error is read and
    logged at DEBUG, nothing reaches the loop's exception handler."""
    caplog.set_level(logging.DEBUG, logger=diag.__name__)
    loop = asyncio.get_running_loop()
    seen: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))

    async def failing_close() -> None:
        await asyncio.sleep(0)
        raise CommunicationError("close failed")

    try:
        await diag._close(failing_close())
        gc.collect()
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(None)
    assert seen == []
    lines = [r for r in caplog.records if "close failed" in r.getMessage()]
    assert [(r.levelno, r.getMessage()) for r in lines] == [
        (logging.DEBUG, "closing the RTC session failed: CommunicationError('close failed')")
    ]


async def test_a_probe_whose_client_closes_under_it_fails_at_once(fake: FakeRtcServer) -> None:
    fake.kind_replies = {1: "silent"}
    client = client_mod.SignalingClient(rtc_config(), port=fake.port)
    await client.open()
    await client.switch_server("127.0.0.1")
    probe_run = diag._Run(rtc_config(), asyncio.get_running_loop(), {})
    async with asyncio.timeout(3):
        probe = asyncio.create_task(diag._probe_kind(probe_run, client, CallKind.COMMAND))
        while not client.calls:
            await asyncio.sleep(0.01)
        await client.close()
        report = await probe
    assert report.outcome.status is StepStatus.FAILED


async def test_the_recording_ice_counts_a_held_relay_whose_first_send_fails() -> None:
    """The data call sends it again by itself, past the recording connection."""
    takers: list[Any] = []
    run = SimpleNamespace(local_candidates=[])
    inner = SimpleNamespace(on_relay_candidate=takers.append)

    def failing(_lines: list[str]) -> None:
        raise CommunicationError("not sent")

    hold_relay(diag._RecordingIce(cast(Any, inner), cast(Any, run)), failing)
    with pytest.raises(CommunicationError):
        takers[0](["candidate:2 typ relay"])
    assert run.local_candidates == ["candidate:2 typ relay"]


@pytest.mark.parametrize("multi", [True, False])
async def test_a_station_that_connects_but_never_speaks_keeps_its_numbers(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch, multi: bool
) -> None:
    monkeypatch.setattr(data_channel_mod, "FIRST_MESSAGE_TIMEOUT", 0.3)
    fake.device_info = dataclasses.replace(DEVICE_INFO, data_channel=multi)
    fake.heartbeat_every = None
    report = await run()
    channel = report.data_channel
    assert channel.outcome.status is StepStatus.FAILED
    assert (channel.ended, channel.kcp_type) == ("silent", 2 if multi else 1)
    assert (channel.messages, channel.refused) == (0, 0)
    assert json.loads(json.dumps(report.as_dict()))["data_channel"]["ended"] == "silent"


async def test_a_start_that_fails_before_ice_has_no_channel_numbers(
    fake: FakeRtcServer, run: Any
) -> None:
    fake.call_reply = "busy"
    channel = (await run()).data_channel
    assert channel.outcome.status is StepStatus.SKIPPED
    assert (channel.ended, channel.kcp_type) == (None, None)


async def test_a_failed_channel_reports_what_its_link_counted(
    fake: FakeRtcServer, run: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(data_channel_mod, "FIRST_MESSAGE_TIMEOUT", 1.2)
    fake.heartbeat_every = None

    def counted() -> Any:
        ice: Any = fake.ice_factory()
        ice.link_counts = lambda: IceLinkCounts(packets=5)
        return ice

    channel = (await run(ice_factory=counted)).data_channel
    assert (channel.ended, channel.packets, channel.watched) == ("silent", 5, 1)
