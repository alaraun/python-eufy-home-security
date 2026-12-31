"""A loopback eufy WebRTC signaling server and station for tests (``rtc`` code).

:class:`FakeRtcServer` answers on UDP on 127.0.0.1 as eufy's signaling server and a
station behind it do: DISCOVER (``server_addr: "self"``), LOGIN with a 401 challenge
carrying the public half of an RSA-1024 key made for the test process, the key exchange and
the login with a saved session key and contact, a MESSAGE, and a CALL with 100 (a TURN
record) then the device's 200 (a synthetic ``sdp_info`` that repeats the client's secrets, optional
``request_id``, ``transport_caps``, ``crypto_key`` and ``crypto_iv``), after which it
trickles the device's ``file_candidate`` INFOs until the client acknowledges them and
acknowledges the client's. Its crypto is the real one, so every attachment the client sends
is decrypted and recorded (:attr:`received`); :meth:`~FakeRtcServer.open_call_ports` names
the private CALLs whose client socket is still open (a private call ends with no HANGUP). It
takes the client's CALL, INFO, ACK, HANGUP and MESSAGE answer only with the header fields a
station expects (a private CALL's mode, INFO sub_id 1, an ACK's or HANGUP's sub_id that of
its CALL, a MESSAGE answer from the socket the request reached); any other form is recorded
in :attr:`~FakeRtcServer.refused` and not acted on.

:meth:`FakeRtcServer.ice_factory` gives the session an in-memory ICE connection
(:class:`PipeIce`) that connects only with the credentials of both ``sdp_info`` and after
the client's first candidate; behind it the station runs a KCP data channel that echoes
every message (:attr:`FakeRtcServer.device_channels`) and records it
(:attr:`FakeRtcServer.device_received`); the client's heartbeats are kept apart
(:attr:`FakeRtcServer.heartbeats`) and answered with nothing, as on a HomeBase 3.

:class:`FakeRtcStation` is that server with a station behind its data channel: a
:class:`~.station.FakeStation` answers the commands it receives (parameter dumps,
settings, arming, history) over the data channel, sealed under the call's media key: the
client's own from its CALL, or the answer's ``crypto_key``.

Scripts: ``call_reply`` (``answer``, ``trying``, ``busy`` (486), ``unavailable`` (480),
``declined`` (100, then 480), ``hangup``, ``silent``) and ``kind_replies`` (the same per
CALL kind), ``answer_extra``, ``lose_calls`` and ``ignore_calls`` (CALLs that get the
server's 100 and never the station's 200), ``refuse_login``, ``drop_logins``,
``drop_discovers``,
``answer_repeats``, ``saddrs`` (the DISCOVER answer's backup servers;
:meth:`~FakeRtcServer.start` a second fake on another loopback address and the first one's
port to serve one), ``ice_connects`` False,
``ack_candidates``/``ack_only``/``echo_infos``, ``pbsdp`` (an answer blob), ``unasked``
(messages the station sends once its data channel is up), ``heartbeat_every`` (None: a
station that sends nothing by itself), ``idle_close`` (the station ends a silent data
channel), and
:meth:`~FakeRtcServer.hang_up`,
:meth:`~FakeRtcServer.break_link`, :meth:`~FakeRtcServer.send_candidate`,
:meth:`~FakeRtcServer.send_info` mid-session. Synthetic identities only
(:data:`~.synthetic.SYNTHETIC`).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import dataclasses
import functools
import json
import os
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Final

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..devices.recipes import RecipeCommand, SubCommand
from ..exceptions import CommunicationError, ProtocolError
from ..models import STATION_CHANNEL
from ..p2p.crypto import GCM_AAD
from ..p2p.messages import (
    CHANNEL_VALUE_CMDS,
    CMD_DATABASE,
    CMD_DATABASE_IMAGE,
    CMD_SET_ARMING,
    ECB_CHANNEL_VALUE_CMDS,
    ECB_STATION_CMDS,
    JSON_TEXT_CALLER_CHANNEL_CMDS,
    JSON_TEXT_CMDS,
    PARAM_QUERY_RTC,
    STRING_CMDS,
    decode_json_payload,
    is_ecb_scalar,
)
from ..p2p.session import STATION_HEADER_CHANNEL
from ..p2p.storage_info import CMD_HUB_STORAGE, CMD_STORAGE
from ..p2p.xzyh import HEADER_LEN, Frame, FrameType, decode_frame, encode_frame
from ..rtc import codec
from ..rtc.codec import (
    BodyType,
    CallBody,
    CallKind,
    ContactBody,
    Endpoint,
    Header,
    KeyExchangeBody,
    MessageBody,
    MessageType,
)
from ..rtc.command import VERSION_GCM, decrypt_command_reply, is_sealed, media_key
from ..rtc.config import RtcConfig
from ..rtc.crypto import DEFAULT_SECRET, aes_ecb_decrypt, aes_ecb_encrypt
from ..rtc.data_channel import (
    HEARTBEAT_FRAME,
    LINK_HEADER_LEN,
    LINK_HEADER_LEN_OLD,
    DataMsgType,
    KcpDataChannel,
    LinkMessage,
)
from ..rtc.media import TurnServer
from ..rtc.sdp import SdpInfo
from ..rtc.session import c_text
from .station import _TALKBACK_STOPS, FakeStation
from .synthetic import SYNTHETIC

#: The synthetic P2P license of the fake station.
LICENSE: Final = "ABCDEF"
#: The synthetic app install id the fake config carries.
APP_ID: Final = "0123456789abcdef"
#: The contact id every key-exchange login of the fake gets.
CONTACT: Final = "c0" * 16
#: The contact id of a login with a saved session key and contact: every CALL that names it is
#: refused with 480 and no 100, as eufy's server refuses one.
SAVED_CONTACT: Final = "c1" * 16
#: The device's answer ``sdp_info`` (SSRCs, kcp_type-2 flag); its content key, IV and ICE
#: credentials go out only with :attr:`FakeRtcServer.echo_key`, :attr:`FakeRtcServer.echo_iv`
#: and :attr:`FakeRtcServer.echo_ice` False.
DEVICE_INFO: Final = SdpInfo(
    audio_ssrc=0x01020304,
    video_ssrc=0x05060708,
    ice_ufrag="dev01",
    ice_pwd="devpassword0123456789ab",  # noqa: S106 - synthetic
    content_key="k" * 16,
    content_iv="i" * 12,
    data_channel=True,
)
#: A TURN record on loopback (no TURN server behind it).
TURN: Final = {
    "turn_addr": "127.0.0.1",
    "turn_port": 3478,
    "turn_user": "user",
    "turn_password": "pass",
}
#: The device's one candidate line, as it sends it.
DEVICE_CANDIDATE: Final = "a=candidate:1 1 UDP 2130706431 127.0.0.1 9 typ host"
#: The ``call_reply`` scripts that refuse a CALL, and the code each answers.
CALL_REFUSALS: Final = {"busy": 486, "unavailable": 480}
#: How often the fake station sends an unacknowledged candidate again.
CANDIDATE_RESEND: Final = 0.2
#: The public-key field a string command carries over WebRTC after its P2P body.
STRING_KEY_FIELD_LEN: Final = 128
#: The body length of an acknowledgement on the data channel (a code, then zero bytes), as a
#: HomeBase 3 sends it.
ACK_BODY_LEN: Final = 132
#: The payload of a station's HEARTBEAT message, as a HomeBase 3 sends it.
STATION_HEARTBEAT: Final = b"heatbeat"
#: The most payload bytes the eufy app puts in one data-channel message; the fake station
#: cuts its frames alike (whether a real one does at this length is not measured).
MESSAGE_LEN: Final = 120_000
#: The code a HomeBase 3 refuses a sealed command with that does not open under the call's
#: key, by frame type; others were not measured and get no answer.
UNOPENED_CODES: Final = {int(FrameType.PARAM_NOTIFY): -104, int(FrameType.CMD_TRANSFER): -5}
#: The CALL kind of a live call.
LIVE_CALL_KIND: Final = int(CallKind.PRIV_MEDIA)
#: The CALL kind of a data call.
DATA_CALL_KIND: Final = int(CallKind.PRIV1)


def is_client_heartbeat(message: LinkMessage) -> bool:
    """Whether ``message`` is the client's heartbeat in the eufy app's form."""
    return message.msg_type == DataMsgType.COMMAND and message.payload == HEARTBEAT_FRAME


def wrong_link_header(message: LinkMessage, *, prefixed: bool) -> str | None:
    """What is off with the link header of the client's ``message`` to a station whose answer
    said kcp_type 2 (``prefixed``) or 1, None when nothing is: it reads the 24-byte header with
    the first and the older 20-byte one with the second, whatever length the header names."""
    want = LINK_HEADER_LEN if prefixed else LINK_HEADER_LEN_OLD
    if message.header_len == want:
        return None
    return f"a message behind the {message.header_len}-byte link header, not {want}"


@functools.cache
def server_key() -> rsa.RSAPrivateKey:
    """The fake server's RSA-1024 key, made once per process."""
    return rsa.generate_private_key(public_exponent=0x10001, key_size=1024)  # noqa: S505 - protocol


#: The firmware :func:`rtc_config` names, as :func:`~..rtc.config.firmware_number` reads it.
FIRMWARE: Final = 3874


def rtc_config(host: str = "127.0.0.1", **kwargs: Any) -> RtcConfig:
    """A config for the fake station (signaling host ``host``), by default at a firmware
    that takes sealed commands; an unknown one (``firmware=None``) takes them clear."""
    kwargs.setdefault("firmware", FIRMWARE)
    return RtcConfig(
        station_sn=SYNTHETIC.station_sn,
        p2p_did=SYNTHETIC.did,
        p2p_license=LICENSE,
        signaling_host=host,
        user_id=SYNTHETIC.account_id,
        app_id=APP_ID,
        **kwargs,
    )


@dataclass
class Received:
    """One packet the fake received, its attachment decrypted when it could be."""

    header: Header
    body: bytes
    addr: tuple[str, int]
    payload: dict[str, Any] | None = None
    at: float = field(default_factory=time.monotonic)
    """When it arrived (``time.monotonic``, the clock of asyncio's default event loop)."""

    @property
    def key(self) -> tuple[int, tuple[str, int]]:
        """What a packet and its copies share: number and socket. Another client's packet can
        carry the same number."""
        return self.header.request_id, self.addr


async def station_heartbeats(channel: KcpDataChannel, every: float | None) -> None:
    """Send the station's HEARTBEAT on its end ``channel`` of a data channel, the first at
    once, then one per ``every`` seconds until the channel ends; None: nothing."""
    with contextlib.suppress(CommunicationError):
        while every is not None:
            await channel.send_message(STATION_HEARTBEAT, msg_type=DataMsgType.HEARTBEAT)
            await asyncio.sleep(every)


class PipeIce:
    """One end of an in-memory ICE connection (:class:`~eufy_home_security.rtc.ice.IceAgent`)."""

    def __init__(self, server: FakeRtcServer | None = None) -> None:
        self._server = server
        self._inbox: asyncio.Queue[bytes | None] = asyncio.Queue()
        self._ended = asyncio.Event()
        self.peer: PipeIce | None = None
        self.credentials: tuple[str, str] | None = None
        self.remote_candidates: list[str] = []
        self.closed = False
        self.connected = False
        self.drop_outbound = False
        self.lines = ["candidate:1 1 udp 2130706431 127.0.0.1 7 typ host"]
        """The candidate lines :meth:`gather` returns."""
        """True: every datagram sent is lost (a peer that went away)."""

    async def gather(
        self, *, local_ufrag: str, local_pwd: str, turn: TurnServer | None
    ) -> list[str]:
        self.credentials = (local_ufrag, local_pwd)
        return list(self.lines)

    def add_remote_candidate(self, candidate: str) -> None:
        self.remote_candidates.append(candidate)

    async def connect(self, *, remote_ufrag: str, remote_pwd: str) -> None:
        server = self._server
        if server is None:
            return
        if not server.ice_connects:
            await self._ended.wait()
            raise CommunicationError("RTC ICE closed while it connected")
        await server.client_candidate.wait()
        device = server.answer_info
        call = server.call_info
        if (remote_ufrag, remote_pwd) != (device.ice_ufrag, device.ice_pwd) or (
            call is None or self.credentials != (call.ice_ufrag, call.ice_pwd)
        ):
            raise CommunicationError("RTC ICE did not connect: credentials do not match")
        self.connected = True
        if self.peer is not None:
            server._attach(self.peer)

    def selected_pair(self) -> tuple[str, str] | None:
        """Both ends are host candidates once connected."""
        return ("host", "host") if self.connected else None

    async def recv(self) -> bytes:
        data = await self._inbox.get()
        if data is None:
            self._inbox.put_nowait(None)
            raise CommunicationError("RTC ICE connection closed")
        return data

    async def send(self, data: bytes) -> None:
        if self.closed or self.peer is None:
            raise CommunicationError("RTC ICE connection closed")
        if not self.drop_outbound:
            self.peer._inbox.put_nowait(data)

    async def close(self) -> None:
        if not self.closed:
            self.closed = True
            self._ended.set()
            self._inbox.put_nowait(None)
            if self.peer is not None:
                self.peer._inbox.put_nowait(None)


@dataclass(eq=False)
class FakeRtcServer(asyncio.DatagramProtocol):
    """eufy's signaling server and a station behind it, on loopback."""

    serial: str = SYNTHETIC.station_sn
    """The station's serial, named in every packet header."""
    call_reply: str = "answer"
    kind_replies: dict[int, str] = field(default_factory=dict)
    """A ``call_reply`` script per CALL kind; a kind not in it takes ``call_reply``."""
    refuse_login: bool = False
    drop_logins: int = 0
    drop_discovers: int = 0
    answer_repeats: int = 1
    request_id: str | None = None
    """The 200's ``request_id``; None leaves it out (as a HomeBase 3 does)."""
    transport_caps: int | None = None
    pbsdp: str | None = None
    """The 200's ``pbsdp`` text; None leaves it out."""
    crypto_key: str | None = None
    """The 200's ``crypto_key``; None leaves it out (as a HomeBase 3 does)."""
    crypto_iv: str | None = None
    """The 200's ``crypto_iv``; None leaves it out."""
    answer_extra: dict[str, Any] = field(default_factory=dict)
    """Fields added to (or replacing those of) the 200's answer."""
    turn: dict[str, Any] | None = field(default_factory=lambda: dict(TURN))
    device_info: SdpInfo = DEVICE_INFO
    """The 200's ``sdp_info``, its content key, IV and ICE credentials replaced by the
    client's (:attr:`echo_key`, :attr:`echo_iv`, :attr:`echo_ice`)."""
    echo_key: bool = True
    """The 200's ``sdp_info`` repeats the client's content key (as a HomeBase 3's does); False:
    it carries :attr:`device_info`'s, which no side seals with."""
    echo_iv: bool = True
    """The same for the content IV."""
    echo_ice: bool = True
    """The 200's ``sdp_info`` repeats the client's ICE username and password (as a
    HomeBase 3's does); False: it carries :attr:`device_info`'s. ICE connects with the ones
    the 200 carried."""
    ice_connects: bool = True
    ack_candidates: bool = True
    """False: the client's candidates are never acknowledged."""
    echo_infos: bool = True
    """The station answers each client INFO with a 200 that repeats its attachment (a
    HomeBase 3 does on a data call), which acknowledges a candidate; a candidate
    :attr:`ack_candidates` or :attr:`ack_only` leaves out gets none. False: it acknowledges
    with an INFO of its own (``file_candidate_ack``)."""
    ack_only: set[int] | None = None
    """The candidate numbers acknowledged; None: all."""
    server_addr: str = "self"
    """The DISCOVER answer's ``server_addr``."""
    saddrs: list[str] = field(default_factory=list)
    """The DISCOVER answer's backup servers."""
    received: list[Received] = field(default_factory=list)
    sessions: dict[str, str] = field(default_factory=dict)
    """Contact id -> session key of every login."""
    several_logins: bool = False
    """Whether every login stays valid beside the later ones, as for clients of different app
    ids; else each login takes the place of the one before."""
    _login_keys: list[str] = field(default_factory=list, init=False)
    _keys: dict[tuple[str, int], str] = field(default_factory=dict, init=False)
    """With :attr:`several_logins`, the session key each client socket sends under."""
    call_info: SdpInfo | None = None
    """The client's ``sdp_info`` of the last CALL."""
    client_candidates: list[dict[str, Any]] = field(default_factory=list)
    device_acks: set[int] = field(default_factory=set)
    device_channels: list[KcpDataChannel] = field(default_factory=list)
    device_received: list[LinkMessage] = field(default_factory=list)
    """Every message the station's data channels received, heartbeats left out."""
    heartbeats: list[LinkMessage] = field(default_factory=list)
    """Every heartbeat of the client the station's data channels received."""
    idle_close: float | None = None
    """Seconds without a message of the client (heartbeats count) after which the station ends
    a data channel, as a HomeBase 3 does; None: never."""
    heartbeat_every: float | None = 2.0
    """Seconds between the station's HEARTBEAT messages, the first as a data channel comes up
    (a HomeBase 3 does both); None: it sends none."""
    unasked: list[tuple[int, bytes]] = field(default_factory=list)
    """``(link type, payload)`` the station sends once a data channel is up."""
    refused: list[str] = field(default_factory=list)
    """Packets and data-channel messages of the client in a form a station does not take (a
    header field off, the link header of the other kcp_type)."""
    port: int = 0
    live_device: Any = None
    """A :class:`~.rtc_media.FakeLiveDevice` that serves every live call (a kind-6 CALL)
    once its ICE connects; None: a live call gets the data channel like any other."""
    data_device: Any = None
    """A :class:`~.rtc_media.FakeLiveDevice` that serves every data call (a kind-5
    CALL) once its ICE connects (:meth:`~.rtc_media.FakeLiveDevice.attach_data`); None:
    the data channel echoes."""
    clock_offset: float = 5.0
    """How far the server's clock is ahead of the host's, in seconds. A LOGIN's 401 carries
    the server's own time as its packet id, as eufy's does; every other answer repeats the
    request's."""
    lose_calls: int = 0
    """How many CALL packets still get lost between the server and the station: each gets the
    server's 100 and nothing from the station. A copy counts like any other packet."""
    ignore_calls: int = 0
    """How many CALLs, from the first on, the station never answers, whatever their copies:
    each packet gets the server's 100 only."""

    def __post_init__(self) -> None:
        self.transport: asyncio.DatagramTransport | None = None
        self.client_candidate = asyncio.Event()
        self.answer_info = self.device_info
        """The ``sdp_info`` of the last 200."""
        self.last_call_kind = -1
        """The kind of the newest CALL received."""
        self._tasks: set[asyncio.Task[None]] = set()
        self._pipes: list[PipeIce] = []
        self._pipe_kinds: dict[PipeIce, int] = {}
        """The kind of the CALL each connected device end serves."""
        self._calls: list[tuple[CallBody, Header, tuple[str, int]]] = []
        self._trickled: set[tuple[int, tuple[str, int]]] = set()
        """The CALLs the station sends its candidate for, by :attr:`Received.key`."""
        self._message_to: set[tuple[str, int]] = set()
        self._call_sub_ids: dict[str, int] = {}
        self._counter = 0

    # ── lifecycle ────────────────────────────────────────────────────────────

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> FakeRtcServer:
        """Listen on ``host`` (a second server: another loopback address, on the first
        one's port, as the client reaches every server on the same port)."""
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(lambda: self, local_addr=(host, port))
        self.port = transport.get_extra_info("sockname")[1]
        return self

    async def close(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.wait(self._tasks)
        if self.live_device is not None:
            await self.live_device.close()
        if self.data_device is not None and self.data_device is not self.live_device:
            await self.data_device.close()
        for channel in self.device_channels:
            await channel.close()
        for pipe in self._pipes:
            await pipe.close()
        if self.transport is not None:
            self.transport.close()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        if isinstance(transport, asyncio.DatagramTransport):
            self.transport = transport

    def ice_factory(self) -> PipeIce:
        """The client end of a new in-memory ICE connection to this station."""
        client, device = PipeIce(self), PipeIce()
        client.peer, device.peer = device, client
        self._pipes += [client, device]
        return client

    def _attach(self, device: PipeIce) -> None:
        if self._attach_live(device):
            return
        channel = KcpDataChannel(device, prefixed=self.device_info.data_channel)
        self.device_channels.append(channel)
        self._spawn(self._echo(channel))
        self._spawn(station_heartbeats(channel, self.heartbeat_every))

    def _attach_live(self, device: PipeIce) -> bool:
        """Hand the device end of a live call to :attr:`live_device`, of a data call to
        :attr:`data_device`; False for any other call."""
        self._pipe_kinds[device] = self.last_call_kind
        if self.data_device is not None and self.last_call_kind == DATA_CALL_KIND:
            self.data_device.attach_data(
                device, self._keyed_call(), prefixed=self.device_info.data_channel
            )
            return True
        if self.live_device is None or self.last_call_kind != LIVE_CALL_KIND:
            return False
        self.live_device.attach(device, self._keyed_call())
        return True

    def _keyed_call(self) -> SdpInfo | None:
        """The client's ``sdp_info`` of the last CALL with the key and IV the call uses: the
        answer's :attr:`crypto_key` / :attr:`crypto_iv`, each when non-empty up to its first
        NUL, else the client's own."""
        call = self.call_info
        if call is None:
            return None
        return dataclasses.replace(
            call,
            content_key=c_text(self.crypto_key) or call.content_key,
            content_iv=c_text(self.crypto_iv) or call.content_iv,
        )

    def _answer_info(self, client: SdpInfo | None) -> SdpInfo:
        """The ``sdp_info`` that answers a CALL carrying ``client``."""
        info = self.device_info
        if client is None:
            return info
        ice = client if self.echo_ice else info
        return dataclasses.replace(
            info,
            ice_ufrag=ice.ice_ufrag,
            ice_pwd=ice.ice_pwd,
            content_key=client.content_key if self.echo_key else info.content_key,
            content_iv=client.content_iv if self.echo_iv else info.content_iv,
        )

    async def _echo(self, channel: KcpDataChannel) -> None:
        with contextlib.suppress(CommunicationError):
            for msg_type, payload in self.unasked:
                await channel.send_message(payload, msg_type=msg_type)
            while True:
                message = await self._next_message(channel)
                await channel.send_message(message.payload, msg_type=message.msg_type)

    async def _next_message(self, channel: KcpDataChannel) -> LinkMessage:
        """The client's next message other than a heartbeat, recorded; one behind the wrong
        link header is refused. Raises
        :class:`~..exceptions.CommunicationError` once the channel ended, also by
        :attr:`idle_close`."""
        while True:
            try:
                async with asyncio.timeout(self.idle_close):
                    message = await channel.recv_message()
            except TimeoutError:
                await channel.close()  # the client's ICE connection ends with it
                raise CommunicationError("the client was silent") from None
            if problem := wrong_link_header(message, prefixed=self.device_info.data_channel):
                self.refused.append(problem)
                continue
            if is_client_heartbeat(message):
                self.heartbeats.append(message)
                continue
            self.device_received.append(message)
            return message

    def _spawn(self, coro: Any) -> None:
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    # ── scripted events ──────────────────────────────────────────────────────

    def kinds(self) -> list[int]:
        """The message types received, in order."""
        return [r.header.message_type for r in self.received]

    def of_type(self, message_type: int) -> list[Received]:
        return [r for r in self.received if r.header.message_type == message_type]

    def placed_calls(self) -> list[Received]:
        """The first packet of every CALL received, in order; its copies (the same packet
        from the same socket again) are left out."""
        first: dict[tuple[int, tuple[str, int]], Received] = {}
        for item in self.of_type(MessageType.CALL):
            if not item.header.is_response:
                first.setdefault(item.key, item)
        return list(first.values())

    def call_kinds(self) -> list[int]:
        """The kind of every CALL received, copies left out, in order (-1: unreadable)."""
        return [_call_kind(r.payload) for r in self.placed_calls()]

    def open_call_ports(self) -> list[int]:
        """The client ports of the private CALLs received whose socket is still
        bound, in order; a call the client ended (locally, no HANGUP) has none.

        Only this process's sockets count where the host lists them (``/dev/fd``): another
        process can take the port of an ended call. Elsewhere any holder of the port does."""
        own = _own_udp_ports()
        ports: list[int] = []
        for item in self.of_type(MessageType.CALL):
            if item.header.is_response:
                continue
            if not CallBody.decode(item.body).uuid:
                continue
            port = item.addr[1]
            if port not in ports and (_udp_port_taken(port) if own is None else port in own):
                ports.append(port)
        return ports

    def _last_call(self, kind: int | None) -> tuple[CallBody, Header, tuple[str, int]]:
        """The last CALL received, or the last one of ``kind``."""
        if kind is None:
            return self._calls[-1]
        uuids = {
            CallBody.decode(item.body).uuid
            for item in self.placed_calls()
            if _call_kind(item.payload) == kind
        }
        return next(call for call in reversed(self._calls) if call[0].uuid in uuids)

    def hang_up(self, kind: int | None = None) -> None:
        """The station hangs up the last call (of ``kind``, when given)."""
        body, _, addr = self._last_call(kind)
        self._device_packet(MessageType.HANGUP, body, None, addr)

    def refuse(self, kind: int, code: int = 480) -> None:
        """Answer the last CALL of ``kind``, already answered, with the error ``code``."""
        body, header, addr = self._last_call(kind)
        self.send(header.response(code), body.without_attachment().encode(), addr)

    async def break_link(self, kind: int | None = None) -> None:
        """The station's side of every ICE connection goes away (of the calls of ``kind``,
        when given)."""
        for pipe in self._pipes:
            if kind is None or self._pipe_kinds.get(pipe) == kind:
                await pipe.close()

    def send_candidate(self, number: int = 0, line: str = DEVICE_CANDIDATE) -> None:
        """The station sends a candidate INFO on the last call (again, for a seen number)."""
        self.send_info({"file_candidate": line, "file_candidate_num": number})

    def send_info(self, payload: dict[str, Any]) -> None:
        """The station sends an INFO with ``payload`` on the last call."""
        body, _, addr = self._calls[-1]
        self._device_packet(MessageType.INFO, body, payload, addr)

    def device_message(self, addr: tuple[str, int], *, flags: int = 0) -> None:
        """A MESSAGE request (the device's ping) to the client at ``addr``."""
        key = self._keys.get(addr, self.sessions[CONTACT])
        header = self._header(
            MessageType.MESSAGE, encrypted=True, body_type=BodyType.MESSAGE, flags=flags
        )
        data = aes_ecb_encrypt(key, header.packet_id, b'{"to": "contact"}')
        self.send(header, MessageBody(0, 2, 0x66, CONTACT, data).encode(), addr)

    # ── wire ─────────────────────────────────────────────────────────────────

    def send(self, header: Header, body: bytes, addr: tuple[str, int]) -> None:
        if header.message_type == MessageType.MESSAGE and not header.is_response:
            self._message_to.add(addr)
        if self.transport is not None and not self.transport.is_closing():
            self.transport.sendto(codec.obfuscate(codec.encode_packet(header, body)), addr)

    def _now(self) -> int:
        return int(time.time() + self.clock_offset)

    def _header(self, message_type: int, **fields: Any) -> Header:
        self._counter = self._counter % 255 + 1
        fields.setdefault("packet_id", self._now())
        return Header(
            message_type=message_type,
            serial=self.serial,
            counter=self._counter,
            route=1,
            sender=Endpoint.DEVICE,
            **fields,
        )

    def _seal(self, packet_id: int, value: dict[str, Any], addr: tuple[str, int]) -> bytes:
        key = self._keys.get(addr, self.sessions[CONTACT])
        return aes_ecb_encrypt(key, packet_id, json.dumps(value).encode())

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        header, body = codec.decode_packet(codec.deobfuscate(data))
        self._handle(Received(header, body, addr), lambda h, b: self.send(h, b, addr))

    def _payload(
        self, header: Header, contact: str, data: bytes, addr: tuple[str, int]
    ) -> dict[str, Any] | None:
        key = self.sessions.get(contact)
        if not data or key is None:
            return None
        for one in self._login_keys if self.several_logins else (key,):
            try:
                plain = aes_ecb_decrypt(one, header.packet_id, data) if header.encrypted else data
                payload = codec.json_text(plain)
            except ProtocolError:
                continue
            if self.several_logins:
                self._keys[addr] = one
            return payload
        return None

    def _handle(self, item: Received, reply: Any) -> None:
        header, body = item.header, item.body
        mtype = header.message_type
        if mtype in (
            MessageType.CALL,
            MessageType.INFO,
            MessageType.ACK,
            MessageType.HANGUP,
            MessageType.REPORT,
        ):
            call = CallBody.decode(body)
            item.payload = self._payload(header, call.contact_id, call.attachment, item.addr)
        elif mtype == MessageType.MESSAGE:
            message = MessageBody.decode(body)
            item.payload = self._payload(header, message.contact_id, message.data, item.addr)
        self.received.append(item)
        if (problem := self._form(item)) is not None:
            self.refused.append(problem)
            return
        if header.is_response:
            return
        if mtype == MessageType.DISCOVER:
            if self.drop_discovers > 0:
                self.drop_discovers -= 1
                return
            answer = {"server_addr": self.server_addr, "timestamp": 1, "saddrs": self.saddrs}
            reply(header.response(200, body_type=BodyType.JSON), json.dumps(answer).encode())
        elif mtype == MessageType.LOGIN:
            if self.drop_logins > 0:
                self.drop_logins -= 1
                return
            self._login(header, body, reply)
        elif mtype == MessageType.MESSAGE:
            reply(header.response(200), MessageBody.decode(body).encode())
        elif mtype == MessageType.CALL:
            self._call(header, CallBody.decode(body), item, reply)
        elif mtype == MessageType.INFO and item.payload is not None:
            self._client_info(CallBody.decode(body), item, reply)

    def _form(self, item: Received) -> str | None:
        """What is off in the client's packet's header; None when a station takes it."""
        header = item.header
        mtype = header.message_type
        if header.is_response:
            if mtype == MessageType.MESSAGE and item.addr not in self._message_to:
                return "MESSAGE 200 from another socket than the request reached"
            return None
        if mtype == MessageType.CALL:
            uuid = CallBody.decode(item.body).uuid
            self._call_sub_ids[uuid] = header.sub_id
            mode = codec.WORK_PROTOCOL if uuid else 0
            if header.mode != mode:
                return f"CALL mode {header.mode}, not {mode}"
        if mtype == MessageType.INFO and header.sub_id != 1:
            return f"INFO sub_id {header.sub_id}, not 1"
        if mtype in (MessageType.ACK, MessageType.HANGUP) and header.sub_id != (
            self._call_sub_ids.get(CallBody.decode(item.body).uuid)
        ):
            return f"{MessageType(mtype).name} sub_id {header.sub_id}, not the CALL's"
        return None

    def _challenge(self, header: Header, reply: Any) -> None:
        modulus = f"{server_key().public_key().public_numbers().n:0256x}"
        own = dataclasses.replace(header, packet_id=self._now())
        blob = aes_ecb_encrypt(DEFAULT_SECRET, own.packet_id, modulus.encode())
        reply(own.response(401, body_type=BodyType.DEFAULT_KEY_BLOB), blob)

    def _identity_ok(self, key: str, salt: int, sealed: bytes) -> bool:
        plain = aes_ecb_decrypt(key, salt, sealed).rstrip(b"\0")
        return plain == f"{SYNTHETIC.did}:{LICENSE}".encode()

    def _login(self, header: Header, body: bytes, reply: Any) -> None:
        if header.body_type == BodyType.KEY_EXCHANGE:
            exchange = KeyExchangeBody.decode(body)
            key = server_key().decrypt(exchange.sealed_key, padding.PKCS1v15()).decode()
            if self.refuse_login or not self._identity_ok(
                key, header.packet_id, exchange.sealed_identity
            ):
                self._challenge(header, reply)
                return
            self.sessions[CONTACT] = key
            self._login_keys.append(key)
            reply(header.response(200, body_type=BodyType.CONTACT), ContactBody(CONTACT).encode())
            return
        if header.body_type == BodyType.CONTACT:
            contact = ContactBody.decode(body)
            known = self.sessions.get(contact.contact_id)
            if known is not None and self._identity_ok(known, header.packet_id, contact.data):
                self.sessions[SAVED_CONTACT] = known
                reply(
                    header.response(200, body_type=BodyType.CONTACT),
                    ContactBody(SAVED_CONTACT).encode(),
                )
                return
        self._challenge(header, reply)

    def _call(self, header: Header, call: CallBody, item: Received, reply: Any) -> None:
        payload = item.payload or {}
        raw = payload.get("sdp_info")
        client = SdpInfo.decode(base64.b64decode(raw)) if isinstance(raw, str) else None
        if client is not None:
            self.call_info = client
        self._calls.append((call, header, item.addr))
        self.last_call_kind = _call_kind(payload)
        script = self.kind_replies.get(_call_kind(payload), self.call_reply)
        if call.contact_id == SAVED_CONTACT:
            script = "unavailable"
        if script == "silent":
            return
        if script in CALL_REFUSALS:
            reply(header.response(CALL_REFUSALS[script]), call.without_attachment().encode())
            return
        trying = {"turn": self.turn} if self.turn else {}
        reply(
            header.response(100),
            CallBody(
                call.channel, call.uuid, CONTACT, self._seal(header.packet_id, trying, item.addr)
            ).encode(),
        )
        if self._lost(item):
            return
        if script == "declined":
            reply(header.response(480), call.without_attachment().encode())
            return
        if script == "hangup":
            self._device_packet(MessageType.HANGUP, call, None, item.addr)
            return
        if script != "answer":
            return
        self.answer_info = self._answer_info(client)
        answer: dict[str, Any] = {
            "sdp_info": base64.b64encode(self.answer_info.encode()).decode(),
            "call_type": "scall",
            "eufy_p2p_type": "priv1",
            "port": codec.UDP_PORT,
        }
        if self.turn:
            answer["turn"] = self.turn
        if self.request_id is not None:
            answer["request_id"] = self.request_id
        if self.transport_caps is not None:
            answer["transport_caps"] = self.transport_caps
        if self.pbsdp is not None:
            answer["pbsdp"] = self.pbsdp
        if self.crypto_key is not None:
            answer["crypto_key"] = self.crypto_key
        if self.crypto_iv is not None:
            answer["crypto_iv"] = self.crypto_iv
        answer |= self.answer_extra
        for _ in range(self.answer_repeats):
            reply(
                header.response(200),
                CallBody(
                    call.channel,
                    call.uuid,
                    CONTACT,
                    self._seal(header.packet_id, answer, item.addr),
                ).encode(),
            )
        if item.key not in self._trickled:
            self._trickled.add(item.key)
            self._spawn(self._trickle(call, item.addr))

    def _lost(self, item: Received) -> bool:
        """Whether a CALL packet does not get the station's answer (:attr:`lose_calls`,
        :attr:`ignore_calls`)."""
        if self.lose_calls > 0:
            self.lose_calls -= 1
            return True
        return item.key in [call.key for call in self.placed_calls()[: self.ignore_calls]]

    async def _trickle(self, call: CallBody, addr: tuple[str, int]) -> None:
        """Send the device's candidate until the client acknowledges it."""
        for _ in range(50):
            if 0 in self.device_acks:
                return
            self._device_packet(
                MessageType.INFO,
                call,
                {"file_candidate": DEVICE_CANDIDATE, "file_candidate_num": 0},
                addr,
            )
            await asyncio.sleep(CANDIDATE_RESEND)

    def _client_info(self, call: CallBody, item: Received, reply: Any) -> None:
        payload = item.payload or {}
        number = payload.get("file_candidate_num")
        acknowledged = "file_candidate" not in payload or (
            self.ack_candidates and (self.ack_only is None or number in self.ack_only)
        )
        if self.echo_infos and acknowledged:
            live = "candidate" in payload  # a HomeBase 3 repeats nothing on a live call
            echo = b"" if live else self._seal(item.header.packet_id, payload, item.addr)
            reply(
                item.header.response(200),
                CallBody(call.channel, call.uuid, CONTACT, echo).encode(),
            )
        ack = payload.get("file_candidate_ack")
        if isinstance(ack, int):
            self.device_acks.add(ack)
            return
        if isinstance(payload.get("candidate"), str):  # a live call's candidate
            self.client_candidates.append(payload)
            self.client_candidate.set()
            return
        if isinstance(number, int) and "file_candidate" in payload:
            self.client_candidates.append(payload)
            self.client_candidate.set()
            if acknowledged and not self.echo_infos:
                self._device_packet(
                    MessageType.INFO, call, {"file_candidate_ack": number}, item.addr
                )

    def _device_packet(
        self, mtype: int, call: CallBody, payload: dict[str, Any] | None, addr: tuple[str, int]
    ) -> None:
        header = self._header(mtype, encrypted=payload is not None, body_type=BodyType.CALL)
        attach = self._seal(header.packet_id, payload, addr) if payload is not None else b""
        self.send(header, CallBody(call.channel, call.uuid, CONTACT, attach).encode(), addr)


class _RtcBrain(FakeStation):
    """A :class:`FakeStation` whose frames go out on a :class:`FakeRtcStation`'s data
    channel, their bodies in clear for the RTC sealing."""

    rtc: FakeRtcStation
    _PARAM_QUERY = PARAM_QUERY_RTC

    def _seal(self, plain: bytes) -> bytes:
        return plain

    def _static_ecb(self, plain: bytes) -> bytes:
        # The WebRTC link holds no static key: an ECB-tagged frame's body goes in clear
        # inside the link's seal, the form the eufy app reads as text after opening it.
        return plain

    def send_frame(
        self,
        ftype: int,
        payload: bytes,
        *,
        cipher: int,
        channel: int = 0,
        subheader: bytes | None = None,
        sealed: bool | None = None,
    ) -> None:
        del sealed  # the RTC layer seals every frame alike
        self.rtc.send_station_frame(
            ftype, payload, subheader or bytes([cipher, 0, 0xFF, cipher, 0, 0]), channel
        )


@dataclass(eq=False)
class FakeRtcStation(FakeRtcServer):
    """A :class:`FakeRtcServer` whose station answers commands on the data channel.

    It takes a command only in the eufy app's form: a COMMAND message holding an XZYH frame
    whose subheader byte 1 (header byte 0x0b) is 0, its body sealed under the call's media key
    (``tag | iv | counter | ciphertext``; with ``sealed`` False, clear) and an empty body always
    clear (the 16-byte header alone); a string command carries the zero-filled public-key field
    after its P2P body; a scalar command (the ECB families) carries its plaintext body in the
    family's length and header channel (:func:`_scalar_problem`), no ECB inside the seal; a
    station-level command names the header channel the eufy app writes
    (:meth:`_station_header`) and a 1350 body's ``mChannel`` equals its header channel. The
    opened command goes to :attr:`station` (a :class:`~.station.FakeStation`, its fields the
    scripts: ``params``, ``rows``, ``guard_mode``, ``reply_to_settings``,
    ``refused_scalars``, ...). Anything else is recorded in
    :attr:`~FakeRtcServer.refused` and not acted on; a sealed command that does not open under
    the call's key is also refused with its code (:data:`UNOPENED_CODES`) in an
    acknowledgement whose header byte 0x0a is 10.

    Its answers on its channel 0 go back as COMMAND messages in clear (the
    acknowledgement: header byte 0x0a :attr:`ack_version`, an ``int32le`` code first, zero
    bytes up to :data:`ACK_BODY_LEN` behind a code alone; with ``empty_acks`` a code-0 one
    has no body), every other frame as a NOTIFY
    message sealed with header byte 0x0a 10 (``tag | iv | ciphertext``; with ``sealed``
    False, clear). ``dump_on_connect`` sends the parameter dump unasked once a data
    channel is up. A frame longer than ``message_len`` goes out in parts. It leaves out the
    20-byte outer head a HomeBase 3 puts before its messages.

    With :attr:`live_device` set it also serves a camera's live call (kind 6) beside its data
    link, as a station the eufy app reaches only over WebRTC does; :meth:`hang_up`,
    :meth:`refuse` and :meth:`break_link` with a call kind end one of the two. For a device
    that is its own station, name it in ``serial`` and its channel in :attr:`command_channel`:
    a 1700 live open or bare live stop on the data link goes to :attr:`live_device` too.
    """

    sealed: bool = True
    dump_on_connect: bool = False
    ack_version: int = 1
    """Header byte 0x0a of an acknowledgement (its body is clear either way): 1 on a
    HomeBase 3."""
    empty_acks: bool = False
    return_unopened: bool = False
    """A channel on which nothing acts on commands: each sealed command comes back
    unopened, as an acknowledgement (header byte 0x0a 1) whose body is the command's sealed
    body as it came; nothing else is done with it."""
    message_len: int = MESSAGE_LEN
    """The most bytes of a frame the station puts in one data-channel message: a longer
    frame goes out in parts, each a message of its own."""
    returned: list[int] = field(default_factory=list)
    """The frame type of every sealed command returned unopened."""
    station: FakeStation = field(default_factory=_RtcBrain)
    commands: list[tuple[int, int, bytes]] = field(default_factory=list)
    """Every command taken: (frame type, subheader dev_type, plaintext)."""
    command_headers: list[bytes] = field(default_factory=list)
    """The 16-byte XZYH header of every command taken, as it came."""
    command_channel: int = STATION_CHANNEL
    """The channel the client's session names for this station itself
    (:attr:`~..p2p.session.StationSession.command_channel`): 255 on every WebRTC-only
    hub, its own channel on a device that is its own station."""

    def __post_init__(self) -> None:
        super().__post_init__()
        if not isinstance(self.station, _RtcBrain):
            raise TypeError("FakeRtcStation.station must be built by the fake")
        self.station.rtc = self
        self.station.serial = self.serial
        self._call_key = ""

    @property
    def key(self) -> bytes:
        """The media key every frame on the newest data channel is sealed under: the answer's
        :attr:`crypto_key` when it is non-empty up to its first NUL, else the client's own
        from that channel's CALL (the client's rule,
        :attr:`~..rtc.session.CallAnswer.call_key`). Raises
        :class:`~..exceptions.ProtocolError` before a data channel is up."""
        return media_key(self._call_key)

    def _attach(self, device: PipeIce) -> None:
        if self._attach_live(device):
            return
        channel = KcpDataChannel(device, prefixed=self.device_info.data_channel)
        call = self._keyed_call()
        self._call_key = call.content_key if call is not None else ""
        self.device_channels.append(channel)
        self._spawn(self._serve(channel))
        self._spawn(station_heartbeats(channel, self.heartbeat_every))

    async def _serve(self, channel: KcpDataChannel) -> None:
        with contextlib.suppress(CommunicationError):
            for msg_type, payload in self.unasked:
                await channel.send_message(payload, msg_type=msg_type)
            if self.dump_on_connect:
                self.station.send_param_dump()
            while True:
                self._on_client_message(await self._next_message(channel))

    def _on_client_message(self, message: LinkMessage) -> None:
        if message.msg_type != DataMsgType.COMMAND:
            self.refused.append(f"data-channel message type {message.msg_type}")
            return
        data = message.payload
        try:
            frame = decode_frame(data)
            sealed = is_sealed(data)
            if sealed and self.return_unopened:
                self.returned.append(frame.type)
                ack = encode_frame(frame.type, frame.payload, bytes([1, *frame.subheader[1:]]))
                self.device_channels[-1].send_nowait(ack, msg_type=DataMsgType.COMMAND)
                return
            if frame.subheader[1] != 0:
                self.refused.append(f"command header byte 0x0b {frame.subheader[1]}, not 0")
                return
            if len(data) == HEADER_LEN:
                plain = b""
            elif sealed != self.sealed:
                self.refused.append(f"a {'sealed' if sealed else 'clear'} command")
                return
            elif sealed:
                try:
                    plain = decrypt_command_reply(self.key, frame.payload)
                except ProtocolError:
                    self._refuse_unopened(frame)
                    raise
            else:
                plain = frame.payload
            if sealed and not plain:
                self.refused.append("a sealed empty body")
                return
        except ProtocolError as exc:
            self.refused.append(f"command not opened: {exc}")
            return
        if (want := self._station_header(frame.type, plain)) is not None and (
            want & 0xFF != frame.subheader[2]
        ):
            self.refused.append(
                f"station command {frame.type} with header channel {frame.subheader[2]}"
            )
            return
        if frame.type == FrameType.PARAM_NOTIFY and plain != PARAM_QUERY_RTC:
            self.refused.append(f"a parameter query with the body {plain.hex()}")
            return
        body = _body_channel(frame.type, plain)
        if body is not None and (not isinstance(body, int) or body & 0xFF != frame.subheader[2]):
            self.refused.append(f"1350 body channel {body}, header channel {frame.subheader[2]}")
            return
        scalar = is_ecb_scalar(frame.type)
        if scalar and (problem := _scalar_problem(frame.type, frame.subheader[2], plain)):
            self.refused.append(problem)
            return
        if frame.type in STRING_CMDS:
            key = plain[-STRING_KEY_FIELD_LEN:]
            if len(plain) <= STRING_KEY_FIELD_LEN or any(key):
                self.refused.append(f"string command {frame.type} without the key field")
                return
            plain = plain[:-STRING_KEY_FIELD_LEN]
        self.command_headers.append(data[:HEADER_LEN])
        self.commands.append((frame.type, frame.subheader[2], plain))
        if self.live_device is not None and _is_solo_live_command(frame.type, plain):
            self.live_device.take_from_station(frame, plain, self._answer_live)
            return
        if scalar:
            self.station._on_ecb(frame.type, frame.subheader, plain)
        else:
            self.station._on_session_frame(frame.type, frame.subheader, plain)
        talk = self.station._talkback_command(frame.type, plain)
        if self.live_device is not None and talk is not None:
            starts = talk not in _TALKBACK_STOPS
            self.live_device.talking = starts and self.station.talkback_start_code == 0

    async def _answer_live(self, frame: bytes) -> None:
        self.device_channels[-1].send_nowait(frame, msg_type=DataMsgType.COMMAND)

    def _refuse_unopened(self, frame: Frame) -> None:
        """Answer a sealed command that did not open, where its code is known."""
        code = UNOPENED_CODES.get(frame.type)
        if code is None:
            return
        body = struct.pack("<i", code).ljust(ACK_BODY_LEN, b"\0")
        ack = encode_frame(frame.type, body, bytes([VERSION_GCM, *frame.subheader[1:]]))
        with contextlib.suppress(CommunicationError):
            self.device_channels[-1].send_nowait(ack, msg_type=DataMsgType.COMMAND)

    def _station_header(self, ftype: int, plain: bytes) -> int | None:
        """The header channel the eufy app writes on a station-level command, None on a
        command to a device: 0 on the parameter query,
        :data:`~..p2p.session.STATION_HEADER_CHANNEL` on an empty-body query, a string command, a station scalar and a JSON-text frame other than the
        caller-channel ones; :attr:`command_channel` on a 1350 to the station (its body names
        that channel, or a station sub-command). Compared by its low byte: a body naming -1
        goes with header 255."""
        if ftype == FrameType.PARAM_NOTIFY:
            return 0
        if not plain or ftype in STRING_CMDS or ftype in ECB_STATION_CMDS:
            return STATION_HEADER_CHANNEL
        if ftype == FrameType.CMD_TRANSFER:
            obj = decode_json_payload(plain) or {}
            station = obj.get("mChannel") == self.command_channel
            return self.command_channel if station or obj.get("cmd") in _STATION_1350_CMDS else None
        if ftype in JSON_TEXT_CMDS - JSON_TEXT_CALLER_CHANNEL_CMDS:
            return STATION_HEADER_CHANNEL
        return None

    def send_station_frame(
        self, ftype: int, payload: bytes, subheader: bytes, channel: int
    ) -> None:
        """Send one station frame on the newest data channel: channel 0 as a COMMAND
        message (an acknowledgement, clear), any other as a NOTIFY message."""
        if not self.device_channels:
            return
        ack = channel == 0
        if ack:
            if self.empty_acks and len(payload) >= 4 and not any(payload):
                payload = b""
            elif len(payload) >= 4 and not any(payload[4:]):
                payload = payload.ljust(ACK_BODY_LEN, b"\0")
            frame = encode_frame(ftype, payload, bytes([self.ack_version, *subheader[1:]]))
        else:
            frame = encode_frame(ftype, payload, subheader)
            if self.sealed:
                frame = _seal_notification(self.key, frame)
        msg_type = DataMsgType.COMMAND if ack else DataMsgType.NOTIFY
        with contextlib.suppress(CommunicationError):
            for start in range(0, len(frame), self.message_len):
                part = frame[start : start + self.message_len]
                self.device_channels[-1].send_nowait(part, msg_type=msg_type)


_SOLO_LIVE_OPEN: Final = int(SubCommand.SUB_CMD_START_LIVESTREAM)

#: 1350 sub-commands addressed to the station whatever channel their body names.
_STATION_1350_CMDS: Final = frozenset(
    {CMD_SET_ARMING, CMD_DATABASE, CMD_DATABASE_IMAGE, CMD_STORAGE, CMD_HUB_STORAGE}
)


def _is_solo_live_command(ftype: int, plain: bytes) -> bool:
    """Whether a command is the 1700 live open or the bare live stop, which a device that is its
    own station can take on its data link."""
    if ftype == FrameType.DOORBELL_PAYLOAD:
        return (decode_json_payload(plain) or {}).get("commandType") == _SOLO_LIVE_OPEN
    return ftype == RecipeCommand.STOP_LIVE_STREAM


def _body_channel(ftype: int, plain: bytes) -> int | str | None:
    """The ``mChannel`` of a 1350 body, which the eufy app writes equal to the header
    channel by its low byte (a body naming -1 goes with header 255), ``"missing"`` when
    the body names none; None for any other frame."""
    if ftype != FrameType.CMD_TRANSFER:
        return None
    channel = (decode_json_payload(plain) or {}).get("mChannel")
    return channel if isinstance(channel, int) else "missing"


def _scalar_problem(ftype: int, header: int, plain: bytes) -> str | None:
    """Why a scalar command's plaintext is not the eufy app's form over WebRTC, None when
    it is: ``[u32 channel]`` (channel-value families, equal to the header channel), ``[u32
    value]``, then the account id NUL-terminated in 128 bytes (all but
    :data:`~..p2p.messages.CHANNEL_VALUE_CMDS`), in clear: no ECB inside the seal."""
    channel_first = ftype in ECB_CHANNEL_VALUE_CMDS or ftype in CHANNEL_VALUE_CMDS
    want = (8 if channel_first else 4) + (0 if ftype in CHANNEL_VALUE_CMDS else 128)
    if len(plain) != want:
        return f"scalar {ftype}: a {len(plain)}-byte body, not {want}"
    if channel_first and (channel := struct.unpack_from("<I", plain)[0]) != header:
        return f"scalar {ftype} body channel {channel}, header channel {header}"
    if ftype not in CHANNEL_VALUE_CMDS:
        account, _, tail = plain[-128:].partition(b"\x00")
        if not account or not account.isascii() or any(tail):
            return f"scalar {ftype}: the account field is not a clear text"
    return None


def _seal_notification(key: bytes, frame: bytes) -> bytes:
    """An XZYH ``frame`` with its body sealed as a station notification:
    ``tag | iv | ciphertext`` (version byte 10, encrypted flag set)."""
    nonce = os.urandom(12)
    sealed = AESGCM(key).encrypt(nonce, frame[HEADER_LEN:], GCM_AAD)
    header = bytearray(frame[:HEADER_LEN])
    header[0x0A] = 10
    header[0x0D] = 1
    struct.pack_into("<I", header, 0x06, len(sealed) + 12)
    return bytes(header) + sealed[-16:] + nonce + sealed[:-16]


def _own_udp_ports() -> frozenset[int] | None:
    """The IPv4 UDP ports this process has bound; None where the host lists no descriptors
    (``/dev/fd``: Linux, macOS and the BSDs have it)."""
    try:
        fds = [int(name) for name in os.listdir("/dev/fd")]
    except OSError:
        return None
    ports = set()
    for fd in fds:
        try:
            copy = os.dup(fd)
        except OSError:  # closed since, as the listing's own is
            continue
        try:
            sock = socket.socket(fileno=copy)
        except OSError:  # not a socket
            os.close(copy)
            continue
        with sock:
            if sock.family == socket.AF_INET and sock.type == socket.SOCK_DGRAM:
                ports.add(sock.getsockname()[1])
    return frozenset(ports)


def _udp_port_taken(port: int) -> bool:
    """Whether any process has ``port`` bound."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind(("0.0.0.0", port))  # noqa: S104 - the client's bind
        except OSError:
            return True
    return False


def _call_kind(payload: dict[str, Any] | None) -> int:
    """The CALL kind a CALL attachment names; -1 when it names none."""
    payload = payload or {}
    pair = (payload.get("call_type"), payload.get("eufy_p2p_type"))
    return next((int(k) for k, types in codec.CALL_TYPES.items() if types == pair), -1)


__all__ = [
    "APP_ID",
    "CONTACT",
    "DEVICE_INFO",
    "LICENSE",
    "SAVED_CONTACT",
    "TURN",
    "FakeRtcServer",
    "FakeRtcStation",
    "PipeIce",
    "Received",
    "is_client_heartbeat",
    "rtc_config",
    "server_key",
]
