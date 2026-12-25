"""Loopback addresses beyond ``127.0.0.1``, for tests that run two servers on one port.

Linux answers on all of ``127.0.0.0/8``. macOS and the BSDs configure ``127.0.0.1`` alone, so
a bind to ``127.0.0.2`` fails there until the address is added to the loopback interface::

    sudo ifconfig lo0 alias 127.0.0.2 up
    sudo ifconfig lo0 alias 127.0.0.3 up

Tests marked :data:`needs_second_loopback` skip on a host where a bind to them fails.
"""

from __future__ import annotations

import socket

import pytest

ALIASES = ("127.0.0.2", "127.0.0.3")
"""The further loopback addresses the suite binds."""


def binds(address: str) -> bool:
    """Whether this host lets a socket bind ``address``."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((address, 0))
        except OSError:
            return False
    return True


needs_second_loopback = pytest.mark.skipif(
    not all(binds(address) for address in ALIASES),
    reason=(
        "needs the loopback addresses 127.0.0.2 and 127.0.0.3 "
        "(macOS: sudo ifconfig lo0 alias 127.0.0.2 up; likewise 127.0.0.3)"
    ),
)
"""Skips a test that binds a loopback address other than ``127.0.0.1`` where the host has none."""
