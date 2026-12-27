"""Hunt 8 (memory and network) regressions. Synthetic inputs only."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.memory.volatility import collect_volatility_output, infer_plugin, normalize_row
from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events


def volatility_records(name: str, payload: object) -> list:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return list(collect_volatility_output(path, plugin=infer_plugin(path)))


def timeline_times(record) -> list[tuple[str, str]]:
    return [(event["timestamp"], event["timestamp_kind"]) for event in iter_artifact_detail_events(record.artifact_type, record.details)]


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


class VolatilityTimesTests(unittest.TestCase):
    """HM-02: Volatility process start/exit and socket creation times reach the timeline."""

    def test_volatility3_process_and_socket_times_are_events(self) -> None:
        (process,) = volatility_records(
            "windows.pslist.json",
            [{"PID": 4100, "PPID": 3200, "ImageFileName": "powershell.exe", "CreateTime": "2024-03-01T09:15:00+00:00", "ExitTime": "2024-03-01T09:20:00+00:00"}],
        )
        (socket,) = volatility_records(
            "windows.netscan.json",
            [{"Proto": "TCPv4", "LocalAddr": "10.0.0.5", "LocalPort": 51512, "ForeignAddr": "203.0.113.10", "ForeignPort": 443, "PID": 4100, "Created": "2024-03-01T09:16:00+00:00"}],
        )
        self.assertEqual(timeline_times(process), [("2024-03-01T09:15:00+00:00", "created"), ("2024-03-01T09:20:00+00:00", "ended")])
        self.assertEqual(timeline_times(socket), [("2024-03-01T09:16:00+00:00", "created")])

    def test_volatility2_times_and_missing_times(self) -> None:
        export = {
            "columns": ["Offset(P)", "Name", "PID", "PPID", "PDB", "Time created", "Time exited"],
            "rows": [
                ["0x3e4e5ee0", "cmd.exe", 1880, 1640, "0x1", "2024-03-01 09:15:00 UTC+0000", ""],
                ["0x3e4e5f00", "Idle", 0, 0, "0x2", "1601-01-01 00:00:00 UTC+0000", None],
            ],
        }
        cmd, idle = volatility_records("psscan.json", export)
        self.assertEqual(timeline_times(cmd), [("2024-03-01T09:15:00+00:00", "created")])
        self.assertEqual((idle.details["created_at"], idle.details["exited_at"], timeline_times(idle)), ("", "", []))


if __name__ == "__main__":
    unittest.main()
