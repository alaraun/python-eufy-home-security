"""Shared fixtures.

Every identity the tests use is synthetic and defined once, in
:data:`eufy_home_security.testing.SYNTHETIC`; a test that needs a second identity (another
account, another station) defines it locally. Real serials, P2P ids, account ids and LAN
addresses must never appear in this repository (``scripts/check_denylist.py``).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from eufy_home_security.devices import capabilities, model_settings
from eufy_home_security.p2p import session as session_module
from eufy_home_security.testing import SYNTHETIC


def shard_of(nodeid: str, total: int) -> int:
    """Which of ``total`` CI jobs runs this test: the same answer in every process."""
    return int.from_bytes(hashlib.sha256(nodeid.encode()).digest()[:8]) % total


def ci_shard() -> tuple[int, int] | None:
    """``TEST_SHARD=<index>/<total>`` (from 0) as numbers, None when it is not set."""
    shard = os.environ.get("TEST_SHARD")
    if shard is None:
        return None
    if (match := re.fullmatch(r"([0-9]+)/([0-9]+)", shard)) is not None:
        index, total = int(match[1]), int(match[2])
        if index < total:
            return index, total
    raise pytest.UsageError(f"TEST_SHARD={shard!r}: expected <index>/<total>, the index from 0")


def pytest_configure() -> None:
    """End the run before it starts on a malformed ``TEST_SHARD``."""
    ci_shard()


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Keep the tests of this CI job's shard."""
    if (shard := ci_shard()) is None:
        return
    index, total = shard
    kept = [item for item in items if shard_of(item.nodeid, total) == index]
    config.hook.pytest_deselected(items=[i for i in items if shard_of(i.nodeid, total) != index])
    items[:] = kept


def _loopback(address: object) -> bool:
    """True for a loopback (or non-IP, e.g. AF_UNIX) socket address."""
    if not isinstance(address, tuple) or not address:
        return True
    host = address[0]
    if host in ("", "localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def _no_network(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Refuse any non-loopback packet or TCP connect outside tests marked ``live``.

    A UDP ``connect`` sends nothing (route lookup), so it passes; a later ``send`` on that
    socket is checked against its peer.
    """
    if request.node.get_closest_marker("live"):
        yield
        return

    def refuse(address: object) -> None:
        if not _loopback(address):
            raise RuntimeError(f"test tried to reach {address!r}; mark it live or use a fake")

    connect, connect_ex = socket.socket.connect, socket.socket.connect_ex
    sendto, send = socket.socket.sendto, socket.socket.send

    def checked_connect(self: socket.socket, address: Any) -> None:
        if self.type != socket.SOCK_DGRAM:
            refuse(address)
        connect(self, address)

    def checked_connect_ex(self: socket.socket, address: Any) -> int:
        if self.type != socket.SOCK_DGRAM:
            refuse(address)
        return connect_ex(self, address)

    def checked_sendto(self: socket.socket, *args: Any) -> int:
        refuse(args[-1])
        return sendto(self, *args)

    def checked_send(self: socket.socket, *args: Any) -> int:
        if self.type == socket.SOCK_DGRAM:
            refuse(self.getpeername())
        return send(self, *args)

    monkeypatch.setattr(socket.socket, "connect", checked_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", checked_connect_ex)
    monkeypatch.setattr(socket.socket, "sendto", checked_sendto)
    monkeypatch.setattr(socket.socket, "send", checked_send)
    yield


SHORT_PARAM_SETTLE = 0.05


@pytest.fixture(autouse=True)
def _short_param_settle(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """A parameter read's settle wait (``PARAM_SETTLE``, 1 s) shortened.

    A read waits it out whenever a paired channel has no block in the dump, and the fake
    station sends every block at once. ``@pytest.mark.real_param_settle`` keeps the real one:
    for a test of what happens within it, or of how soon a read ends. A live test keeps it too.
    """
    if not any(map(request.node.get_closest_marker, ("live", "real_param_settle"))):
        monkeypatch.setattr(session_module, "PARAM_SETTLE", SHORT_PARAM_SETTLE)


@pytest.fixture
def station_sn() -> str:
    return SYNTHETIC.station_sn


DOOR_BLOCKS: dict[str, dict[str, Any]] = {
    "T8502": {"lock": {"param": 1912, "contexts": {"standalone": 6000}}},
    "T8453": {
        "garage": {
            "state": 7500,
            "motors": 7501,
            "sensors": 7502,
            "control": {"cmd": 1700, "subCmd": 7500},
        }
    },
}


def _clear_model_memos() -> None:
    model_settings._load.cache_clear()
    model_settings.bundled_codes.cache_clear()
    capabilities._GENERATED_PROFILES.clear()


@pytest.fixture
def door_models(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    """The bundled model files, T8502 with a ``lock`` and T8453 with a ``garage``."""
    root = tmp_path_factory.mktemp("models")
    source = Path(str(model_settings._root()))
    for path in source.glob("*.json"):
        shutil.copyfile(path, root / path.name)
    for code, block in DOOR_BLOCKS.items():
        doc = json.loads((root / f"{code}.json").read_text("utf-8"))
        doc.update(block)
        (root / f"{code}.json").write_text(json.dumps(doc), "utf-8")
    monkeypatch.setattr(model_settings, "_root", lambda: root)
    _clear_model_memos()
    yield
    _clear_model_memos()
