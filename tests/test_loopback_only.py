"""tests/loopback_only.py: no server started by a test is reachable from the network."""

from __future__ import annotations

import asyncio
import importlib.util
import socket
import unittest

from tests import loopback_only  # noqa: F401 - the guard under test

EVERY_ADDRESS = "0.0.0.0"


class LoopbackOnlyTests(unittest.TestCase):
    def test_a_server_on_every_address_listens_on_loopback(self) -> None:
        for host in ("", EVERY_ADDRESS):
            with self.subTest(host=host), socket.create_server((host, 0)) as server:
                self.assertEqual(server.getsockname()[0], "127.0.0.1")

    def test_event_loops_listen_on_loopback(self) -> None:
        """uvicorn runs on uvloop where it is installed, which listens without the socket module's ``listen``."""

        async def address() -> str:
            server = await asyncio.get_running_loop().create_server(asyncio.Protocol, EVERY_ADDRESS, 0)
            try:
                return server.sockets[0].getsockname()[0]
            finally:
                server.close()

        factories = [asyncio.new_event_loop]
        if importlib.util.find_spec("uvloop"):
            import uvloop

            factories.append(uvloop.new_event_loop)
        for factory in factories:
            loop = factory()
            try:
                self.assertEqual(loop.run_until_complete(address()), "127.0.0.1", factory)
            finally:
                loop.close()

    def test_an_address_of_the_network_is_refused(self) -> None:
        with socket.socket() as server, self.assertRaisesRegex(OSError, "loopback"):
            server.bind(("192.0.2.1", 0))


if __name__ == "__main__":
    unittest.main()
