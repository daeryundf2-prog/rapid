"""Hunt 8 (Linux and macOS) regressions: Unified Log walks, systemd links, accounts, homes, log caps, at jobs,
launchd plists, FSEvents, journald arrays, drop-in sources, sudo lines, syslog years, SSH keys and macOS crontabs."""

from __future__ import annotations

import gzip
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.journald import JournaldProvider
from rapidtriage.artifacts.linux import (
    LinuxSystemArtifactsProvider,
    parse_auth_log_line,
    years_before_last_line,
)
from rapidtriage.artifacts.macos import MacOsSystemArtifactsProvider
from rapidtriage.artifacts.unified_log import UnifiedLogProvider
from tests.test_journald import make_journal
from tests.unified_log_fixture import write_fixture


def write(path: Path, data: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    return path


class _Evidence(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)

    def rows(self, artifact_type: str, root: Path | None = None) -> list[dict]:
        return [
            {**row.details, "path": row.path}
            for row in LinuxSystemArtifactsProvider().collect(root or self.root)
            if row.artifact_type == artifact_type
        ]

    def lock(self, folder: Path) -> None:
        """Refuse the listing of ``folder``, as the system does without the right to read it; Windows knows no mode 0."""
        write(folder / "x", "x")
        scandir, locked = os.scandir, folder.resolve()

        def refused(path="."):
            if Path(os.fsdecode(path)).resolve() == locked:
                raise PermissionError(13, "Permission denied", str(folder))
            return scandir(path)

        patcher = mock.patch("os.scandir", refused)
        patcher.start()
        self.addCleanup(patcher.stop)


class UnifiedLogUnreadableFolderTests(_Evidence):
    """H8-01: an unreadable folder costs that folder only, with a row that names it."""

    def collect(self) -> tuple[int, list[tuple[str, str, bool]]]:
        rows = list(UnifiedLogProvider().collect(self.root))
        events = sum(row.artifact_type == "macos-unified-log-event" for row in rows)
        diagnostics = [
            (row.details.get("reason"), Path(row.path).name, bool(row.details.get("unread_directory")))
            for row in rows if row.artifact_type == "macos-unified-log-diagnostic"
        ]
        return events, diagnostics

    def test_unreadable_folder_inside_the_raw_store(self) -> None:
        store = self.root / "private/var/db/diagnostics"
        write_fixture(store, self.root / "private/var/db/uuidtext")
        self.lock(store / "HighVolume")
        events, diagnostics = self.collect()
        self.assertEqual(events, 4)
        self.assertEqual(diagnostics, [("read-error", "HighVolume", True)])

    def test_unreadable_folder_before_a_logarchive(self) -> None:
        store = self.root / "z-collection/system_logs.logarchive"
        write_fixture(store, store)
        self.lock(self.root / "a-unreadable")
        events, diagnostics = self.collect()
        self.assertEqual(events, 4)
        self.assertEqual(diagnostics, [("read-error", "a-unreadable", True)])


class SystemdAbsoluteLinkTests(_Evidence):
    """H8-02: an absolute unit link names a file of the evidence, never one of the analysis machine."""

    def test_links_resolve_inside_the_evidence(self) -> None:
        evidence, host = self.root / "evidence", self.root / "analysis-host"
        write(evidence / "opt/app/app.service", "[Service]\nExecStart=/opt/app/.cache/implant\n")
        units = evidence / "etc/systemd/system"
        units.mkdir(parents=True)
        os.symlink("/opt/app/app.service", units / "app.service")
        outside = write(host / "lib/systemd/system/resolved.service", "[Service]\nExecStart=/HOST/ONLY/binary\n")
        os.symlink(str(outside), units / "dbus-org.resolve1.service")
        write(evidence / "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
        services = {row["unit_name"]: row for row in self.rows("linux-systemd-service", evidence)}
        app = services.pop("app.service")
        self.assertEqual(app["exec_start"], ["/opt/app/.cache/implant"])
        self.assertEqual(Path(app["source_path"]), (evidence / "opt/app/app.service").resolve())
        self.assertEqual((app["unit_link_target"], Path(app["unit_link_path"]).name), ("/opt/app/app.service", "app.service"))
        self.assertEqual(services, {})
        missing = [row for row in self.rows("collection-error", evidence) if row.get("reason") == "link-target-missing"]
        self.assertEqual([(row["unit_name"], row["link_target"]) for row in missing], [("dbus-org.resolve1.service", str(outside))])
        self.assertTrue(Path(missing[0]["source_path"]).is_relative_to(evidence))


class ShadowDuplicateTests(_Evidence):
    """H8-03: the first shadow line of an account is the one that logs on; a later line is named, not shown."""

    def test_first_line_wins_and_the_duplicate_is_named(self) -> None:
        write(self.root / "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
        write(self.root / "etc/shadow", "root::19000:0:99999:7:::\nroot:!:19000:0:99999:7:::\n")
        [row] = self.rows("linux-user-profile")
        self.assertEqual((row["password_status"], row["shadow_source_line"], row["shadow_duplicate_lines"]), ("empty", 1, [2]))
        self.assertIn("login-without-password", row["risk_flags"])
        self.assertIn("duplicate-shadow-entry", row["risk_flags"])


def fsevents_page(signature: bytes, records: list[tuple[str, int, int]]) -> bytes:
    body = b""
    for path, event_id, flags in records:
        extra = {b"2SLD": struct.pack("<Q", 77), b"3SLD": struct.pack("<Qi", 77, 501)}[signature]
        body += path.encode() + b"\0" + struct.pack("<QI", event_id, flags) + extra
    return signature + struct.pack("<II", 0, 12 + len(body)) + body


class FsEventsVersionThreeTests(_Evidence):
    """H8-08: FSEvents pages of macOS 14 and later (3SLD) are read like those of version 2."""

    def test_3sld_records(self) -> None:
        write(self.root / "System/Library/.keep", "")
        records = [("Users/alice/Desktop/plan.docx", 1000, 0x00800001), ("Users/alice/.Trash/plan.docx", 1001, 0x00800008)]
        write(self.root / ".fseventsd/0000000000002000", gzip.compress(fsevents_page(b"3SLD", records)))
        [row] = [row.details for row in MacOsSystemArtifactsProvider().collect(self.root) if row.artifact_type == "macos-fsevents-file"]
        self.assertEqual((row["fsevents_status"], row["fsevents_version"], row["fsevents_record_count"]), ("parsed", "3", 2))
        first = row["fsevents_records"][0]
        self.assertEqual((first["path"], first["event_id"], first["node_id"], first["v3_unknown_value"]),
                         ("Users/alice/Desktop/plan.docx", 1000, 77, 501))
        self.assertEqual(row["fsevents_records"][1]["flag_names"], ["Renamed", "IsFile"])


class JournalSlotOrderTests(_Evidence):
    """H8-09: one array slot pointing at a later valid entry costs that slot, not the entries between."""

    def test_slot_pointing_ahead(self) -> None:
        path = self.root / "var/log/journal/m/system.journal"
        path.parent.mkdir(parents=True)
        data, offsets = make_journal([[f"MESSAGE=entry {i}".encode()] for i in range(1, 7)])
        struct.pack_into("<Q", data, offsets["arrays"][1] + 24, offsets["entries"][5])
        path.write_bytes(bytes(data))
        rows = list(JournaldProvider().collect(self.root))
        entries = [row.details for row in rows if row.artifact_type == "linux-journald-entry"]
        self.assertEqual([row["fields"]["MESSAGE"] for row in entries], [f"entry {i}" for i in (1, 3, 4, 5, 6)])
        self.assertEqual(entries[-1]["entry_array_offset"], offsets["arrays"][5])
        issues = [row.details for row in rows if row.artifact_type == "linux-journald-diagnostic"]
        self.assertEqual([(row["reason"], row["source_offset"]) for row in issues],
                         [("invalid-entry-order", offsets["arrays"][1] + 24)])


class EmptyShellAccountTests(_Evidence):
    """H8-11: a system account with an empty shell field (/bin/sh) can log on and is listed."""

    def test_daemon_with_empty_shell(self) -> None:
        write(self.root / "etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:\ngames:x:5:60:games:/usr/games:/usr/sbin/nologin\n")
        write(self.root / "etc/shadow", "root:!:19000::::::\ndaemon:$6$salt$abcdefghijklmnop:19000::::::\ngames:*:19000::::::\n")
        users = {row["user"]: row for row in self.rows("linux-user-profile")}
        self.assertEqual(sorted(users), ["daemon", "root"])
        self.assertIn("interactive-shell", users["daemon"]["risk_flags"])


class SudoFieldOrderTests(unittest.TestCase):
    """H8-12: a working folder named "x ; COMMAND=…" changes neither the command nor the run-as user of a sudo line."""

    def test_folder_name_with_command_key(self) -> None:
        row = parse_auth_log_line(
            "2024-05-01T10:00:00+00:00 web sudo: alice : TTY=pts/0 ; PWD=/tmp/x ; COMMAND=/usr/bin/true ; USER=root ; "
            "COMMAND=/bin/rm -rf /var/log"
        )
        self.assertEqual((row["run_as"], row["cwd"], row["command"]), ("root", "/tmp/x ; COMMAND=/usr/bin/true", "/bin/rm -rf /var/log"))


class SystemdNumericRootTests(_Evidence):
    """H8-13: User=0 runs a service as root."""

    def test_user_zero(self) -> None:
        write(self.root / "etc/systemd/system/a.service", "[Service]\nUser=0\nExecStart=/opt/a\n")
        write(self.root / "etc/systemd/system/b.service", "[Service]\nUser=root\nExecStart=/opt/b\n")
        rows = {row["unit_name"]: row for row in self.rows("linux-systemd-service")}
        self.assertEqual(rows["a.service"]["risk_flags"], rows["b.service"]["risk_flags"])
        self.assertIn("runs-as-root", rows["a.service"]["risk_flags"])
        self.assertEqual(rows["a.service"]["risk_score"], rows["b.service"]["risk_score"])


class SyslogYearBoundaryTests(unittest.TestCase):
    """H8-14: a December line written late after the new year's first line is not a second year change."""

    def test_late_december_line(self) -> None:
        lines = [f"{day} host cron[1]: x" for day in ("Dec 31 23:59:58", "Jan  1 00:00:01", "Dec 31 23:59:59", "Jan 01 00:00:02")]
        self.assertEqual(years_before_last_line(lines), [1, 0, 1, 0])


class FsEventsDamagedGzipTests(_Evidence):
    """H8-17: a damaged gzip FSEvents log says so and offers no strings of its compressed bytes."""

    def test_damaged_deflate_stream(self) -> None:
        write(self.root / "System/Library/.keep", "")
        raw = gzip.compress(fsevents_page(b"2SLD", [("Users/alice/Desktop/plan.docx", 1000, 0x00800001)]) * 50, mtime=0)
        write(self.root / ".fseventsd/0000000000003000", raw[:10] + bytes([raw[10] ^ 0xFF]) + raw[11:])
        [row] = [row.details for row in MacOsSystemArtifactsProvider().collect(self.root) if row.artifact_type == "macos-fsevents-file"]
        self.assertEqual((row["fsevents_status"], row["fsevents_record_count"]), ("damaged-compression", 0))
        self.assertEqual((row["string_samples"], row["path_candidates"]), ([], []))


if __name__ == "__main__":
    unittest.main()
