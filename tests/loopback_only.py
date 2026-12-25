"""Tests never open a port to the network.

A test that starts the web server on every address, or a server whose refusal to do so broke, would
serve the computer's files to the local network. Importing this module makes every bind of this process
stay on loopback: "all addresses" becomes the loopback address and any other address is refused.
The event loops (asyncio, uvloop) bind through the same method. ``tests/__init__.py`` imports it, so it
holds in every test module that imports anything from ``tests``. Child processes are not covered: start
their servers on 127.0.0.1.
"""

from __future__ import annotations

import errno
import ipaddress
import socket

_real_bind = socket.socket.bind
_LOOPBACK = {socket.AF_INET: "127.0.0.1", socket.AF_INET6: "::1"}


def _bind_on_loopback(self: socket.socket, address: object, /) -> None:
    if self.family in _LOOPBACK and isinstance(address, tuple):
        host = address[0]
        if host in ("", "0.0.0.0", "::"):
            address = (_LOOPBACK[self.family], *address[1:])
        elif host != "localhost" and not ipaddress.ip_address(host.partition("%")[0]).is_loopback:
            raise OSError(errno.EADDRNOTAVAIL, f"a test may only bind loopback addresses, not {host}")
    _real_bind(self, address)


socket.socket.bind = _bind_on_loopback  # type: ignore[method-assign]
