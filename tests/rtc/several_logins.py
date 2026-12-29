"""A station that several signaling logins call at once: one fake server and live device per login
behind one loopback port, with a limit on the live calls that run together."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable
from typing import Any

from eufy_home_security.rtc import codec
from eufy_home_security.rtc.codec import CallBody, MessageType
from eufy_home_security.testing.cloud import camera_device, station_device
from eufy_home_security.testing.rtc import (
    LICENSE,
    LIVE_CALL_KIND,
    FakeRtcServer,
    PipeIce,
    _own_udp_ports,
)
from eufy_home_security.testing.rtc_media import STOP_LIVE, FakeLiveDevice

STATION = "T9000P4000000001"
BATTERY = "T8160P4000000002"
MAINS = ("T8410P4000000003", "T8417P4000000004", "T8416P4000000005", "T8600P4000000006")
CAMERAS = (BATTERY, *MAINS)
"""Serials by channel, from 0: a camera with a battery comes first in the device list."""


def pro_station(serial: str = STATION) -> dict[str, Any]:
    return station_device(serial, name="Pro") | {
        "p2p_license": LICENSE,
        "signaling_servers": ["127.0.0.1", "sig.example.com"],
        "webrtc_sdk_version": "1.0",
        "main_sw_version": "4.1.0.0",
    }


def cameras_of(*serials: str, station_sn: str = STATION) -> list[dict[str, Any]]:
    return [
        camera_device(sn, station_sn=station_sn) | {"device_channel": channel}
        for channel, sn in enumerate(serials)
    ]


class _Ice(PipeIce):
    """The client end of a live call, whose station end is found by the call's credentials."""

    def __init__(self, station: SeveralLogins) -> None:
        super().__init__()
        self._station = station

    async def connect(self, *, remote_ufrag: str, remote_pwd: str) -> None:
        for login in self._station.logins:
            info = login.call_info
            if info is not None and self.credentials == (info.ice_ufrag, info.ice_pwd):
                self._server = login
                login.ice = self
                if self.peer is not None:
                    login._pipes += [self, self.peer]
        await super().connect(remote_ufrag=remote_ufrag, remote_pwd=remote_pwd)


class Login(FakeRtcServer):
    """What the station sees of one login."""

    app_id: str = ""
    ice: PipeIce | None = None
    accepted: bool = False
    call_port: int = 0

    @property
    def running(self) -> bool:
        """Whether its live call was taken and its connection, or before one its socket, is
        not closed."""
        if self.ice is None:
            return self.accepted and self.call_port in (_own_udp_ports() or ())
        return self.accepted and not self.ice.closed

    @property
    def device(self) -> FakeLiveDevice:
        device = self.live_device
        assert isinstance(device, FakeLiveDevice)
        return device

    @property
    def channel(self) -> int:
        """The camera channel its live open named."""
        return self.device.commands[0][1]

    @property
    def stops(self) -> int:
        """The live stops its device took."""
        return [command for _, command in self.device.taken].count(STOP_LIVE)


class SeveralLogins(asyncio.DatagramProtocol):
    """The station: ``limit`` live calls run together, one more gets ``over`` (a
    ``call_reply`` script). A live call ends a running one of the same app id."""

    def __init__(self, serial: str, *, limit: int = 99, over: str = "busy") -> None:
        self.serial = serial
        self.limit = limit
        self.over = over
        self.scripts: list[str] = []
        """The answers to the first live calls, whatever runs; then the limit decides."""
        self.on_refusal: Callable[[SeveralLogins], None] | None = None
        self.device_options: dict[int, dict[str, Any]] = {}
        """Options of the live device of login n (from 0)."""
        self.logins: list[Login] = []
        self.most = 0
        """The most live calls that ran together."""
        self.port = 0
        self._transport: asyncio.DatagramTransport | None = None
        self._by_addr: dict[Any, Login] = {}
        self._pipes: list[PipeIce] = []

    async def start(self) -> SeveralLogins:
        loop = asyncio.get_running_loop()
        self._transport, _ = await loop.create_datagram_endpoint(
            lambda: self, local_addr=("127.0.0.1", 0)
        )
        self.port = self._transport.get_extra_info("sockname")[1]
        return self

    async def close(self) -> None:
        for login in self.logins:
            login.transport = None  # shared
            await login.close()
        for pipe in self._pipes:
            await pipe.close()
        if self._transport is not None:
            self._transport.close()

    def ice_factory(self) -> PipeIce:
        client, device = _Ice(self), PipeIce()
        client.peer, device.peer = device, client
        self._pipes += [client, device]
        return client

    @property
    def running(self) -> list[Login]:
        return [login for login in self.logins if login.running]

    def tasks(self) -> set[asyncio.Task[Any]]:
        """The fake's own tasks."""
        return {t for login in self.logins for t in (*login._tasks, *login.device._tasks)}

    def client_ports(self) -> list[int]:
        """The ports of the client's sockets (logins and calls) that are still bound."""
        bound = _own_udp_ports()
        assert bound is not None
        return [port for _, port in self._by_addr if port in bound]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        login = self._by_addr.get(addr) or self._place(data, addr)
        login.datagram_received(data, addr)
        self.most = max(self.most, len(self.running))

    def _place(self, data: bytes, addr: tuple[str, int]) -> Login:
        """The login a new client socket belongs to: a call's by its session key, else new."""
        header, body = codec.decode_packet(codec.deobfuscate(data))
        if header.message_type == MessageType.CALL:
            call = CallBody.decode(body)
            for login in self.logins:
                with contextlib.suppress(ValueError):
                    if payload := login._payload(header, call.contact_id, call.attachment):
                        self._by_addr[addr] = login
                        login.call_port = addr[1]
                        self._decide(login, payload["eufy_app_id"])
                        return login
        options = self.device_options.get(len(self.logins), {})
        login = Login(serial=self.serial, live_device=FakeLiveDevice(**options))
        login.transport = self._transport
        self.logins.append(login)
        self._by_addr[addr] = login
        return login

    def _decide(self, login: Login, app_id: str) -> None:
        login.app_id = app_id
        for other in self.running:
            if other.app_id == app_id:
                other.hang_up(LIVE_CALL_KIND)
        script = "answer" if len(self.running) < self.limit else self.over
        if self.scripts:
            script = self.scripts.pop(0)
        login.kind_replies[LIVE_CALL_KIND] = script
        login.accepted = script == "answer"
        if not login.accepted and self.on_refusal is not None:
            self.on_refusal(self)
