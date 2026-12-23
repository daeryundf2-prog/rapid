"""Rows that public sample files of other forensic projects showed to be wrong; the bytes here are built from the formats."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.remote_access import (
    collect_third_party_remote_control_artifacts,
)
from rapidtriage.artifacts.windows.system import WindowsSystemArtifactsProvider


class PublicSampleRowTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def write(self, relative: str, text: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))

    def test_teamviewer_connection_lists_are_sessions_with_utc_times(self) -> None:
        """plaso ``teamviewer_connections_outgoing`` and ``..._incoming``: id, name (incoming), start and end in UTC, local
        user, type, session id. The rows had no time and no partner id."""
        session = "{b3a4df33-d027-44d5-b50f-4e61115494d4}"
        incoming = f"1660360496\tKim PC\t16-02-2024 14:16:32\t16-02-2024 14:18:36\tIEUser\tRemoteControl\t{session}\t\r\n"
        outgoing = f"\r\n1660360497      20-02-2024 13:10:33      20-02-2024 13:11:52      A User      FileTransfer      {session}\r\n"
        self.write("Program Files/TeamViewer/Connections_incoming.txt", incoming)
        self.write("Users/kim/AppData/Roaming/TeamViewer/Connections.txt", outgoing)
        rows = {Path(row.path).name: row.details for row in collect_third_party_remote_control_artifacts(self.root)}
        details = rows["Connections_incoming.txt"]
        [first] = details["session_candidates"]
        self.assertEqual((first["partner_name"], first["local_user"], first["direction"]), ("Kim PC", "IEUser", "incoming"))
        self.assertEqual((first["timestamp"], first["ended_at"]), ("2024-02-16T14:16:32+00:00", "2024-02-16T14:18:36+00:00"))
        self.assertEqual((details["timestamp"], details["timezone"]), ("2024-02-16T14:16:32+00:00", "UTC"))
        [second] = rows["Connections.txt"]["session_candidates"]
        self.assertEqual((second["partner_id"], second["partner_name"], second["local_user"]), ("1660360497", "", "A User"))
        self.assertEqual((second["direction"], second["source_line"]), ("outgoing", 2))
        self.assertEqual(rows["Connections.txt"]["file_transfer_indicators"], [second])

    def test_the_windows_firewall_log_is_no_web_server_log(self) -> None:
        """pfirewall.log (Microsoft, "Interpreting the Windows Firewall log") has a W3C header; the sample of plaso gave a
        ``web-server-log`` row beside the ``firewall-log`` row."""
        text = (
            "#Version: 1.5\r\n#Software: Microsoft Windows Firewall\r\n#Fields: date time action protocol src-ip dst-ip src-port "
            "dst-port\r\n2005-04-11 08:05:57 DROP UDP 123.45.78.90 123.156.78.255 137 137\r\n"
        )
        self.write("Windows/System32/LogFiles/Firewall/pfirewall.log", text)
        rows = [row.artifact_type for row in WindowsSystemArtifactsProvider().collect(self.root)]
        self.assertEqual((rows.count("firewall-log"), rows.count("web-server-log")), (1, 0))


if __name__ == "__main__":
    unittest.main()
