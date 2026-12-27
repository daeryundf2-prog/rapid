"""Hunt 8 (Linux and macOS) regressions: Unified Log walks, systemd links, accounts, homes, log caps, at jobs,
launchd plists, FSEvents, journald arrays, drop-in sources, sudo lines, syslog years, SSH keys and macOS crontabs."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.unified_log import UnifiedLogProvider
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

    def lock(self, folder: Path) -> None:
        write(folder / "x", "x")
        os.chmod(folder, 0)
        self.addCleanup(os.chmod, folder, 0o755)


@unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads a folder without permissions")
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


if __name__ == "__main__":
    unittest.main()
