"""Loopback peers of the client's real ICE: a TURN server that allocates, late or never, and
relays, and a station that can block or not nominate the direct path."""

from __future__ import annotations

import asyncio
import hashlib
import struct
import time
from typing import Any

from eufy_home_security.rtc.ice import require_aioice
from eufy_home_security.rtc.media import TurnServer

REALM, USER, PASSWORD = "realm", "user", "pass"


class _Allocation(asyncio.DatagramProtocol):
    """One client's relayed address: a socket that passes on what a bound channel names."""

    def __init__(self, server: TurnStandIn, client: tuple[str, int]) -> None:
        self.server = server
        self.client = client
        self.peers: dict[int, tuple[str, int]] = {}
        """The peer of each channel; a packet of any other peer is dropped, as a server without
        a permission for it does."""

    def connection_made(self, transport: Any) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        for channel, peer in self.peers.items():
            if peer == addr:
                header = struct.pack("!HH", channel, len(data))
                self.server.transport.sendto(header + data, self.client)


class TurnStandIn(asyncio.DatagramProtocol):
    """Challenges an ALLOCATE as TURN servers do (401), then by ``script``: ``allocates`` after
    ``delay`` seconds, ``refuses`` it (403), or stays ``silent`` from the first packet on."""

    def __init__(self, script: str = "allocates", delay: float = 0.0) -> None:
        self.script = script
        self.delay = delay
        self.asked_at: float | None = None
        """When the first packet came (``time.monotonic``)."""
        self.allocated_at: float | None = None
        """When the first allocation was answered."""
        self.made: list[tuple[str, int]] = []
        """The relayed address of every allocation made."""
        self.passed_on = 0
        """The client's packets passed on to a peer."""
        self._allocations: dict[tuple[str, int], _Allocation] = {}
        self._stun = require_aioice().stun
        self._key = hashlib.md5(f"{USER}:{REALM}:{PASSWORD}".encode()).digest()  # noqa: S324
        self._answered: set[bytes] = set()
        self._tasks: set[asyncio.Task[None]] = set()

    async def start(self) -> TurnStandIn:
        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(
            lambda: self, local_addr=("127.0.0.1", 0)
        )
        return self

    def close(self) -> None:
        for task in self._tasks:
            task.cancel()
        for allocation in self._allocations.values():
            allocation.transport.close()
        self.transport.close()

    @property
    def open(self) -> int:
        """Allocations made and not yet deleted."""
        return len(self._allocations)

    @property
    def record(self) -> dict[str, Any]:
        """The CALL answer's ``turn`` that names this server."""
        port = self.transport.get_extra_info("sockname")[1]
        return {
            "turn_addr": "127.0.0.1",
            "turn_port": port,
            "turn_user": USER,
            "turn_password": PASSWORD,
        }

    @property
    def server(self) -> TurnServer:
        server = TurnServer.from_json(self.record)
        assert server is not None
        return server

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.asked_at = self.asked_at or time.monotonic()
        if self.script == "silent":
            return
        try:
            request = self._stun.parse_message(data)
        except ValueError:
            self._pass_on(data, addr)
            return
        if request.transaction_id in self._answered:
            return  # sent again while the answer waits
        self._answered.add(request.transaction_id)
        method = self._stun.Method
        if "USERNAME" not in request.attributes:
            challenge = {"ERROR-CODE": (401, "Unauthorized"), "REALM": REALM, "NONCE": b"nonce"}
            self._answer(request, addr, self._stun.Class.ERROR, challenge)
        elif request.message_method == method.ALLOCATE:
            task = asyncio.get_running_loop().create_task(self._allocate(request, addr))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        elif request.message_method == method.CHANNEL_BIND:
            peer = request.attributes["XOR-PEER-ADDRESS"]
            self._allocations[addr].peers[request.attributes["CHANNEL-NUMBER"]] = peer
            self._answer(request, addr, self._stun.Class.RESPONSE, {})
        else:
            lifetime = request.attributes.get("LIFETIME", 600)
            if lifetime == 0 and (ended := self._allocations.pop(addr, None)) is not None:
                ended.transport.close()
            self._answer(request, addr, self._stun.Class.RESPONSE, {"LIFETIME": lifetime})

    def _pass_on(self, data: bytes, addr: tuple[str, int]) -> None:
        channel, length = struct.unpack("!HH", data[:4])
        if (allocation := self._allocations.get(addr)) is not None:
            self.passed_on += 1
            allocation.transport.sendto(data[4 : 4 + length], allocation.peers[channel])

    async def _allocate(self, request: Any, addr: tuple[str, int]) -> None:
        await asyncio.sleep(self.delay)
        if self.script == "refuses":
            self._answer(request, addr, self._stun.Class.ERROR, {"ERROR-CODE": (403, "Forbidden")})
            return
        transport, allocation = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: _Allocation(self, addr), local_addr=("127.0.0.1", 0)
        )
        self.allocated_at = self.allocated_at or time.monotonic()
        self._allocations[addr] = allocation
        self.made.append(transport.get_extra_info("sockname"))
        attributes = {
            "LIFETIME": 600,
            "XOR-MAPPED-ADDRESS": addr,
            "XOR-RELAYED-ADDRESS": self.made[-1],
        }
        self._answer(request, addr, self._stun.Class.RESPONSE, attributes)

    def _answer(
        self, request: Any, addr: tuple[str, int], kind: Any, attributes: dict[str, Any]
    ) -> None:
        answer = self._stun.Message(
            message_method=request.message_method,
            message_class=kind,
            transaction_id=request.transaction_id,
            attributes=attributes,
        )
        if "USERNAME" in request.attributes:
            answer.add_message_integrity(self._key)
        if not self.transport.is_closing():
            self.transport.sendto(bytes(answer), addr)


def make_station() -> Any:
    """The station's ICE connection (controlling): an ``aioice.Connection`` for the client's
    credentials ``abcd`` / 22 times ``p``. ``deaf_to`` and ``passive_to`` (``direct``,
    ``relay``) name the paths whose checks it ignores, and those it answers without a check or
    a nomination of its own; ``relayed`` is the client's relayed address and ``heard`` the
    paths its checks came on."""
    aioice = require_aioice()

    class Station(aioice.Connection):  # type: ignore[misc, name-defined]
        def __init__(self) -> None:
            super().__init__(ice_controlling=True, use_ipv6=False)
            self.remote_username, self.remote_password = "abcd", "p" * 22
            self.deaf_to: set[str] = set()
            self.passive_to: set[str] = set()
            self.relayed: list[tuple[str, int]] = []
            self.heard: list[str] = []

        def path(self, addr: tuple[str, int]) -> str:
            return "relay" if addr in self.relayed else "direct"

        def request_received(self, message: Any, addr: tuple[str, int], protocol: Any) -> None:
            self.heard.append(self.path(addr))
            if self.path(addr) not in self.deaf_to:
                super().request_received(message, addr, protocol)

        def check_incoming(self, message: Any, addr: tuple[str, int], protocol: Any) -> None:
            if self.path(addr) not in self.passive_to:
                super().check_incoming(message, addr, protocol)

    return Station()
