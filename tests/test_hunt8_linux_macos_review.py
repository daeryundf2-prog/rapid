"""Review of hunt 8 (Linux and macOS): sudo lines read more than one way, journald slots, unpacked log limits,
evidence names on a case-insensitive disk, macOS crontabs and at-job here-documents."""

from __future__ import annotations

import unittest

from rapidtriage.artifacts.linux import auth_log_risk_flags, parse_auth_log_line


class SudoReadingsTests(unittest.TestCase):
    """R-01: " ; TTY=" in the arguments is no refusal reason, and " ; USER=" in the folder picks no run-as user."""

    def test_fake_fields_in_the_arguments(self) -> None:
        row = parse_auth_log_line(
            "2024-05-01T10:00:00+00:00 web sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; "
            "COMMAND=/bin/sh -c rm -rf /var/log ; TTY=pts/9 ; PWD=/ ; USER=nobody ; COMMAND=/usr/bin/true"
        )
        self.assertEqual(
            (row["event_type"], row["denied_reason"], row["run_as"], row["cwd"], row["command"]),
            ("sudo-command", "", "root", "/home/alice",
             "/bin/sh -c rm -rf /var/log ; TTY=pts/9 ; PWD=/ ; USER=nobody ; COMMAND=/usr/bin/true"),
        )
        self.assertNotIn("sudo_fields_ambiguous", row)

    def test_user_key_in_the_folder_leaves_the_run_as_user_open(self) -> None:
        row = parse_auth_log_line(
            "2024-05-01T10:00:00+00:00 web sudo: alice : TTY=pts/0 ; PWD=/tmp/a ; USER=nobody ; COMMAND=/bin/true ; b ; "
            "USER=root ; COMMAND=/bin/rm -rf /var/log"
        )
        self.assertEqual((row["run_as"], row["cwd"]), ("", ""))
        self.assertEqual(row["run_as_candidates"], ["nobody", "root"])
        self.assertEqual(row["cwd_candidates"], ["/tmp/a", "/tmp/a ; USER=nobody ; COMMAND=/bin/true ; b"])
        self.assertEqual(row["command"], "/bin/true ; b ; USER=root ; COMMAND=/bin/rm -rf /var/log")
        self.assertIn("sudo-fields-ambiguous", auth_log_risk_flags(row))

    def test_refusal_reasons_stay(self) -> None:
        for reason in ("user NOT in sudoers", "3 incorrect password attempts"):
            row = parse_auth_log_line(
                f"May  1 10:00:00 web sudo: bob : {reason} ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/id"
            )
            self.assertEqual((row["event_type"], row["denied_reason"], row["run_as"]), ("sudo-denied", reason, "root"))


if __name__ == "__main__":
    unittest.main()
