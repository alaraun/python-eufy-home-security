"""``testing/rtc.py``: the fake WebRTC station's own contract."""

from __future__ import annotations

import asyncio
import os
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Iterator
from typing import Any, cast

import pytest

from eufy_home_security.exceptions import CallRefusedError, CommunicationError
from eufy_home_security.p2p.xzyh import (
    HEADER_LEN,
    FrameCipher,
    FrameType,
    decode_frame,
    encode_frame,
)
from eufy_home_security.rtc import codec
from eufy_home_security.rtc.client import SignalingClient
from eufy_home_security.rtc.codec import (
    BodyType,
    CallBody,
    CallKind,
    ContactBody,
    Header,
    MessageBody,
    MessageType,
)
from eufy_home_security.rtc.command import encrypt_command
from eufy_home_security.rtc.data_channel import (
    HEARTBEAT_FRAME,
    DataMsgType,
    KcpDataChannel,
    LinkMessage,
)
from eufy_home_security.rtc.sdp import SdpInfo
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.rtc import (
    CONTACT,
    DEVICE_INFO,
    LICENSE,
    SAVED_CONTACT,
    FakeRtcServer,
    FakeRtcStation,
    Received,
    rtc_config,
    server_key,
)

ADDR = ("127.0.0.1", 40000)


def _packet(message_type: int, body: bytes, **fields: Any) -> bytes:
    header = Header(message_type=message_type, packet_id=1, serial=SYNTHETIC.station_sn, **fields)
    return codec.obfuscate(codec.encode_packet(header, body))


def _call(uuid: str = "") -> bytes:
    return CallBody(0, uuid, CONTACT).encode()


@pytest.mark.parametrize(
    ("packets", "refused"),
    [
        ([(MessageType.CALL, _call(), {"mode": codec.WORK_PROTOCOL, "sub_id": 1})], "CALL mode"),
        ([(MessageType.CALL, _call("u" * 16), {"mode": 0, "sub_id": 1})], "CALL mode"),
        ([(MessageType.INFO, _call(), {"sub_id": 2, "body_type": BodyType.CALL})], "INFO sub_id"),
        (
            [
                (MessageType.CALL, _call("u" * 16), {"mode": codec.WORK_PROTOCOL, "sub_id": 3}),
                (MessageType.HANGUP, _call("u" * 16), {"sub_id": 1, "body_type": BodyType.CALL}),
            ],
            "HANGUP sub_id",
        ),
        ([(MessageType.ACK, _call("v" * 16), {"sub_id": 1})], "ACK sub_id"),
        (
            [
                (
                    MessageType.MESSAGE,
                    MessageBody(0, 2, 0x66, CONTACT).encode(),
                    {"is_response": True},
                )
            ],
            "MESSAGE 200",
        ),
    ],
)
def test_the_fake_refuses_a_header_a_station_does_not_take(
    packets: list[tuple[int, bytes, dict[str, Any]]], refused: str
) -> None:
    fake = FakeRtcServer(call_reply="silent")
    for message_type, body, fields in packets:
        fake.datagram_received(_packet(message_type, body, **fields), ADDR)
    assert [p.split(" ")[0:2] for p in fake.refused] == [refused.split(" ")[0:2]]


def test_the_fake_takes_the_forms_a_station_takes() -> None:
    fake = FakeRtcServer(call_reply="silent")
    uuid = "u" * 16
    fake.datagram_received(
        _packet(MessageType.CALL, _call(uuid), mode=codec.WORK_PROTOCOL, sub_id=3), ADDR
    )
    fake.datagram_received(_packet(MessageType.INFO, _call(uuid), sub_id=1), ADDR)
    fake.datagram_received(_packet(MessageType.ACK, _call(uuid), sub_id=3), ADDR)
    fake.datagram_received(_packet(MessageType.HANGUP, _call(uuid), sub_id=3), ADDR)
    assert fake.refused == []


def test_the_fake_config_uses_synthetic_identities() -> None:
    config = rtc_config()
    assert config.station_sn == SYNTHETIC.station_sn
    assert config.p2p_did == SYNTHETIC.did
    assert config.identity == f"{SYNTHETIC.did}:{LICENSE}".encode()
    assert config.user_id == SYNTHETIC.account_id


def test_the_device_answer_round_trips_through_sdp_info() -> None:
    assert SdpInfo.decode(DEVICE_INFO.encode()) == DEVICE_INFO


def test_the_server_key_is_made_once_and_is_rsa_1024() -> None:
    assert server_key() is server_key()
    assert server_key().key_size == 1024


def test_the_package_and_its_fakes_import_without_aioice() -> None:
    """The core and the rtc modules load without the extra; only ICE needs it."""
    code = (
        "import sys; sys.modules['aioice'] = None\n"
        "import eufy_home_security, eufy_home_security.testing, eufy_home_security.testing.rtc\n"
        "import eufy_home_security.rtc.session, eufy_home_security.rtc.ice\n"
        "from eufy_home_security.exceptions import MissingDependencyError\n"
        "try:\n"
        "    eufy_home_security.rtc.ice.IceTransport()\n"
        "except MissingDependencyError as err:\n"
        "    print(err.extra)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=50, check=False
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "rtc"


def test_a_refused_packet_is_not_acted_on() -> None:
    fake = FakeRtcServer()  # an accepted CALL would be answered
    fake.datagram_received(_packet(MessageType.CALL, _call(), mode=codec.WORK_PROTOCOL), ADDR)
    assert len(fake.refused) == 1
    assert fake._calls == []


def test_only_the_401_carries_the_servers_own_time() -> None:
    """By default a time other than the host's, so a client that expects its own fails."""
    fake = FakeRtcServer()
    answers: list[Header] = []
    fake.send = lambda header, body, addr: answers.append(header)  # type: ignore[method-assign]
    for kind in (MessageType.DISCOVER, MessageType.LOGIN):
        fake.datagram_received(_packet(kind, b"", counter=9, route=7), ADDR)
    discovered, challenge = answers
    assert discovered.packet_id == 1
    assert challenge.packet_id - time.time() == pytest.approx(5, abs=1.5)
    assert (challenge.code, challenge.counter, challenge.route) == (401, 9, 7)


async def test_a_call_after_a_login_with_a_saved_session_key_is_refused_at_once() -> None:
    """The one-request login with a saved session key and contact is answered 200, as eufy's
    server answers it, but no CALL on it gets through: 480 and no 100."""
    fake = await FakeRtcServer().start()
    client = SignalingClient(rtc_config(), port=fake.port)
    try:
        await client.open()
        await client.login()
        key = client._session_key
        assert key is not None
        header = client._header(MessageType.LOGIN, mode=0, body_type=BodyType.CONTACT)
        identity = client._crypto.seal(key, header.packet_id, rtc_config().identity)
        answer, body = await client._request(
            header, ContactBody(CONTACT, identity).encode(), timeout=3
        )
        assert answer.code == 200
        client._contact_id = ContactBody.decode(body).contact_id
        assert client._contact_id == SAVED_CONTACT
        call = await client.call(CallKind.PRIV1, sdp_info=DEVICE_INFO)
        with pytest.raises(CallRefusedError) as caught:
            await call.wait_answer(3)
        assert caught.value.code == 480
        assert call.codes == [480]
        await client.login()  # the key exchange again
        call = await client.call(CallKind.PRIV1, sdp_info=DEVICE_INFO)
        await call.wait_answer(3)
        assert call.codes == [100, 200]
    finally:
        await client.close()
        await fake.close()


def test_the_webrtc_fakes_static_key_bodies_go_in_clear(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every body the P2P fake sends under the static key (an ECB-tagged state frame) is
    clear on the WebRTC fake: the link holds no static key."""
    fake = FakeRtcStation(serial=SYNTHETIC.station_sn)
    sent: list[tuple[int, bytes]] = []
    monkeypatch.setattr(
        fake, "send_station_frame", lambda ftype, payload, _sub, _ch: sent.append((ftype, payload))
    )
    station = fake.station
    station.send_alarm_mode(1, cipher=FrameCipher.ECB)
    station.send_alarm_frame(0x04B1, 7, channel=0, cipher=FrameCipher.ECB)
    station.send_playback_end(cipher=FrameCipher.ECB)
    station.send_download_finish()
    station.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 1}, cipher=FrameCipher.ECB)

    ended = station.playback_end_frame(cipher=FrameCipher.GCM).payload  # the clear body
    assert [s for s in sent if s[0] != FrameType.DOWNLOAD_FINISH] == [
        (FrameType.ALARM_MODE_NOTIFY, (1).to_bytes(4, "little") + bytes(12)),
        (0x04B1, (7).to_bytes(4, "little")),
        (FrameType.RECORD_PLAY_CTRL, ended.ljust(16, b"\0")),
        (0x0517, bytes(16)),
        (FrameType.NOTIFY_PAYLOAD, b'{"cmd": 1}\x00\x00'),
    ]


class _Channel:
    """A data channel that keeps what the fake station sends."""

    def __init__(self) -> None:
        self.sent: list[tuple[int, bytes]] = []

    def send_nowait(self, frame: bytes, *, msg_type: int) -> None:
        self.sent.append((msg_type, frame))


def _keyed_station(channel: _Channel) -> FakeRtcStation:
    """A fake station whose call is keyed ``k...`` and whose data channel is ``channel``."""
    fake = FakeRtcStation(serial=SYNTHETIC.station_sn)
    fake._call_key = "k" * 16
    fake.device_channels.append(cast(KcpDataChannel, channel))
    return fake


@pytest.mark.parametrize("fault", ["wrong key", "damaged tag"])
@pytest.mark.parametrize(
    ("ftype", "code"), [(FrameType.PARAM_NOTIFY, -104), (FrameType.CMD_TRANSFER, -5), (1224, None)]
)
def test_the_fake_station_refuses_a_command_it_cannot_open_with_a_clear_code(
    ftype: int, code: int | None, fault: str
) -> None:
    """The acknowledgement a HomeBase 3 sends: header byte 0x0a 10 around a clear 132-byte
    body; a frame type whose code was not measured gets none."""
    channel = _Channel()
    fake = _keyed_station(channel)
    key = b"w" * 16 if fault == "wrong key" else fake.key
    sealed = bytearray(encrypt_command(key, encode_frame(ftype, b"{}", bytes(6)), 0))
    if fault == "damaged tag":
        sealed[HEADER_LEN] ^= 1
    fake._on_client_message(LinkMessage(DataMsgType.COMMAND, 0, bytes(sealed)))

    assert fake.refused == ["command not opened: RTC command reply did not authenticate"]
    assert fake.commands == []
    answers = [(kind, decode_frame(data)) for kind, data in channel.sent]
    assert [(k, f.type, f.subheader[0], f.payload) for k, f in answers] == (
        []
        if code is None
        else [(DataMsgType.COMMAND, ftype, 10, struct.pack("<i", code) + bytes(128))]
    )


def test_the_fake_station_acknowledges_in_a_clear_132_byte_body() -> None:
    """Header byte 0x0a 1 and a code behind which all is zero; a longer answer stays whole."""
    channel = _Channel()
    fake = _keyed_station(channel)
    listing = struct.pack("<i", 0) + b"list"
    for body in (bytes(16), listing):
        fake.send_station_frame(FrameType.CMD_TRANSFER, body, bytes(6), 0)
    frames = [decode_frame(data) for _, data in channel.sent]
    assert [(f.subheader[0], f.payload) for f in frames] == [(1, bytes(132)), (1, listing)]


_HOLD_A_PORT = """
import socket, sys
held = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
held.bind(("0.0.0.0", 0))
print(held.getsockname()[1], flush=True)
sys.stdin.read()
"""


@pytest.fixture
def foreign_port() -> Iterator[int]:
    """A UDP port another process holds."""
    with subprocess.Popen(
        [sys.executable, "-c", _HOLD_A_PORT], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as other:
        assert other.stdout is not None
        yield int(other.stdout.readline())
        other.kill()


def _called_from(*ports: int) -> FakeRtcServer:
    """A fake that got one private CALL from each of ``ports``."""
    fake = FakeRtcServer(call_reply="silent")
    for port in ports:
        call = _packet(MessageType.CALL, _call("u" * 16), mode=codec.WORK_PROTOCOL, sub_id=1)
        fake.datagram_received(call, ("127.0.0.1", port))
    return fake


@pytest.mark.skipif(not os.path.isdir("/dev/fd"), reason="reads /dev/fd")
def test_a_port_another_process_took_is_no_open_call(foreign_port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as own:
        own.bind(("0.0.0.0", 0))  # noqa: S104 - the client's bind
        port = own.getsockname()[1]
        fake = _called_from(foreign_port, port, port)  # the last call got an ended one's port
        assert fake.open_call_ports() == [port]
    assert fake.open_call_ports() == []


def test_without_proc_any_holder_of_the_port_counts(
    foreign_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_proc(path: str) -> list[str]:
        raise FileNotFoundError(path)

    monkeypatch.setattr("os.listdir", no_proc)
    assert _called_from(foreign_port).open_call_ports() == [foreign_port]


def _scripted_call(fake: FakeRtcServer, packets: list[int]) -> list[tuple[int, int]]:
    """``(request number, code)`` of each answer to CALL packets with the packet ids
    ``packets``."""
    fake.sessions[CONTACT] = "k" * 16
    answers: list[tuple[int, int]] = []
    for packet_id in packets:
        header = Header(
            message_type=MessageType.CALL,
            packet_id=packet_id,
            serial=SYNTHETIC.station_sn,
            mode=codec.WORK_PROTOCOL,
        )
        item = Received(header, _call(f"{packet_id:016}"), ADDR)
        fake._trickled.add(item.key)  # no loop runs: no candidate
        fake._handle(item, lambda h, _b: answers.append((h.packet_id, h.code)))
    return answers


def test_a_copy_of_an_answered_call_is_answered_again_as_the_same_call() -> None:
    fake = FakeRtcServer()
    assert _scripted_call(fake, [1, 1]) == [(1, 100), (1, 200), (1, 100), (1, 200)]
    assert len(fake.placed_calls()) == 1
    assert fake.call_kinds() == [-1]


def test_lost_calls_get_the_servers_100_and_the_next_packet_an_answer() -> None:
    fake = FakeRtcServer(lose_calls=2)
    assert _scripted_call(fake, [1, 1, 1]) == [(1, 100), (1, 100), (1, 100), (1, 200)]


def test_an_ignored_call_stays_unanswered_and_the_next_one_is_answered() -> None:
    fake = FakeRtcServer(ignore_calls=1)
    answers = _scripted_call(fake, [1, 1, 2, 1, 2])
    assert answers == [(1, 100), (1, 100), (2, 100), (2, 200), (1, 100), (2, 100), (2, 200)]


@pytest.mark.parametrize("kind", [FakeRtcServer, FakeRtcStation])
async def test_the_fake_keeps_heartbeats_apart_and_ends_a_silent_channel(
    kind: type[FakeRtcServer],
) -> None:
    """Heartbeats and commands alike hold a channel up under ``idle_close``; nothing answers a
    heartbeat, and only one in the eufy app's exact form is one."""
    fake = kind(idle_close=0.6)
    ice = fake.ice_factory()
    assert ice.peer is not None
    fake._attach(ice.peer)
    channel = KcpDataChannel(ice)
    command = encode_frame(FrameType.PARAM_NOTIFY, b"", bytes(6))
    marked = encode_frame(FrameType.DEV_STATUS, b"", bytes([1, 0, 0xFF, 0, 0, 0]))
    try:
        for payload in (HEARTBEAT_FRAME, command, HEARTBEAT_FRAME, marked):
            await channel.send_message(payload)
            await asyncio.sleep(0.25)
        assert [m.payload for m in fake.heartbeats] == [HEARTBEAT_FRAME] * 2
        assert [m.payload for m in fake.device_received] == [command, marked]
        async with asyncio.timeout(2):
            failure = await channel.wait_closed()
        assert isinstance(failure, CommunicationError)
    finally:
        await channel.close()
        await fake.close()


def test_two_calls_with_one_packet_number_are_two_calls() -> None:
    """The number is short: another client's CALL can carry the same one."""
    fake = FakeRtcServer()
    header = Header(message_type=MessageType.CALL, packet_id=1, serial=SYNTHETIC.station_sn)
    other = ("127.0.0.1", ADDR[1] + 1)
    fake.received = [Received(header, b"", addr) for addr in (ADDR, ADDR, other)]
    assert [item.addr for item in fake.placed_calls()] == [ADDR, other]
    fake.ignore_calls = 1
    assert [fake._lost(item) for item in fake.received] == [True, True, False]
