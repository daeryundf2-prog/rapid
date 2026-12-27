"""Hunt 8 (memory and network) regressions. Synthetic inputs only."""

from __future__ import annotations

import unittest

from rapidtriage.artifacts.memory.volatility import normalize_row


class Volatility2Ipv6EndpointTests(unittest.TestCase):
    """HM-01: Volatility 2 writes IPv6 endpoints as "addr:port" without brackets."""

    def test_ipv6_listener_and_loopback_peers_are_not_external(self) -> None:
        rows = {
            ":::0": normalize_row({"Proto": "TCPv6", "LocalAddr": ":::135", "ForeignAddr": ":::0", "State": "LISTENING"}, plugin="netscan"),
            "::1:5357": normalize_row({"Proto": "TCPv6", "LocalAddr": "::1:49158", "ForeignAddr": "::1:5357"}, plugin="netscan"),
            "2001:db8::7:443": normalize_row({"Proto": "TCPv6", "LocalAddr": "::1:49158", "ForeignAddr": "2001:db8::7:443"}, plugin="netscan"),
        }
        self.assertEqual(
            {key: (row["local_address"], row["foreign_address"]) for key, row in rows.items()},
            {
                ":::0": ("[::]:135", "[::]:0"),
                "::1:5357": ("[::1]:49158", "[::1]:5357"),
                "2001:db8::7:443": ("[::1]:49158", "[2001:db8::7]:443"),
            },
        )
        self.assertNotIn("external-network-connection", rows[":::0"]["risk_flags"])
        self.assertNotIn("external-network-connection", rows["::1:5357"]["risk_flags"])
        self.assertIn("external-network-connection", rows["2001:db8::7:443"]["risk_flags"])

    def test_udp_wildcard_and_ipv4_endpoints_are_kept(self) -> None:
        row = normalize_row({"LocalAddr": "10.0.0.5:49160", "ForeignAddr": "*:*"}, plugin="netscan")
        self.assertEqual((row["local_address"], row["foreign_address"]), ("10.0.0.5:49160", "*:*"))


if __name__ == "__main__":
    unittest.main()
