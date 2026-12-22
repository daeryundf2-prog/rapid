"""OpenSSH and WinSCP values.

Sources: sshd(8) (authorized_keys options, known_hosts format); WinSCP ``HierarchicalStorage.cpp`` ``UnMungeStr``.
"""

from __future__ import annotations

import base64
import unittest

from rapidtriage.artifacts.windows.system_extras.ssh import (
    openssh_fingerprint,
    parse_known_hosts,
    parse_public_key_line,
    parse_ssh_config,
    parse_winscp_ini,
)
from tests.test_export_row_readers import TemporaryRoot

KEY_BLOB = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))
KEY_TEXT = base64.b64encode(KEY_BLOB).decode()


class SshTests(TemporaryRoot):
    def test_options_with_quoted_spaces_do_not_hide_the_key(self) -> None:
        """sshd(8): spaces are allowed in options within double quotes."""
        parsed = parse_public_key_line(f'command="run ssh-agent \\"x\\"",no-pty ssh-ed25519 {KEY_TEXT} a b')
        self.assertEqual((parsed["key_type"], parsed["fingerprint_sha256"]), ("ssh-ed25519", openssh_fingerprint(KEY_BLOB)))
        self.assertEqual((parsed["options"], parsed["key_comment"]), ('command="run ssh-agent \\"x\\"",no-pty', "a b"))

    def test_known_host_with_a_port(self) -> None:
        path = self.write("known_hosts", f"[jump.example]:2200,[203.0.113.9]:2200 ssh-ed25519 {KEY_TEXT}\nplain.example ssh-ed25519 {KEY_TEXT}\n")
        rows = [record.details for record in parse_known_hosts(path, "p", user="a")]
        self.assertEqual([(row["host"], row["port"]) for row in rows], [("jump.example", 2200), ("plain.example", None)])

    def test_winscp_strings(self) -> None:
        """UnMungeStr: %XX escapes; UTF-8 when the text starts with an escaped byte order mark, else the ANSI code page."""
        text = "[Sessions\\%EF%BB%BF%EC%84%9C%EB%B2%84]\nHostName=h\nUserName=%EF%BB%BF%EA%B9%80\nPublicKeyFile=C%3A%5C%B1%E8.ppk\n[SshHostKeys]\nssh-ed25519@22:h=0x1,0x2\n"
        session, host_key = [record.details for record in parse_winscp_ini(self.write("WinSCP.ini", text), "p", user="a")]
        self.assertEqual((session["session_name"], session["user_name"], session["public_key_file"]), ("서버", "김", "C:\\김.ppk"))
        self.assertNotIn("key_sha256", host_key)
        self.assertEqual(len(host_key["key_text_sha256"]), 64)

    def test_client_settings_before_the_first_host_line(self) -> None:
        """ssh_config(5): settings apply to all hosts until the first Host or Match line."""
        path = self.write("config", "ProxyJump gate.example\nUser ops\nHost build\n  HostName 10.0.0.5\n")
        rows = [record.details for record in parse_ssh_config(path, "p", user="kim")]
        self.assertEqual(
            [(row["source_offset"], row["session_name"], row["host_name"], row["user_name"], row["proxy_jump"]) for row in rows],
            [(1, "*", "", "ops", "gate.example"), (3, "build", "10.0.0.5", "", "")],
        )


if __name__ == "__main__":
    unittest.main()
