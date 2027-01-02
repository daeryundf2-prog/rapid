"""A folder is a connected volume only when the system says so, and a time of a FAT volume has no zone."""

from __future__ import annotations

import datetime as dt
import os
import sys
import tempfile
import time
import unittest
from contextlib import AbstractContextManager
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.system.webshell import webshell_timeline_correlation
from rapidtriage.core import connected_volume
from rapidtriage.core.collection_scope import evidence_of
from rapidtriage.core.docs import run_docs_search
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.files.recorded_times import file_modified, folder_modified
from rapidtriage.core.input_root import resolve_input_root
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.timeline import run_timeline
from rapidtriage.core.timeline.builder import event_types

STORED = dt.datetime(2024, 1, 5, 9, 0, 2)
SHIFT = dt.timedelta(hours=9)
WALL, GIVEN = "2024-01-05T09:00:02", "2024-01-05T00:00:02+00:00"


def on_fat(shift: dt.timedelta = SHIFT) -> AbstractContextManager[object]:
    name = "_windows_shift" if sys.platform == "win32" else "_posix_shift"
    return mock.patch.object(connected_volume, name, lambda *_: shift)


class ConnectedVolumeTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.top = Path(temp.name).resolve()

    def folder(self, name: str) -> Path:
        path = self.top / name
        path.mkdir(parents=True)
        note = path / "note.txt"
        note.write_text("fraud note", encoding="utf-8")
        moment = (STORED - SHIFT).replace(tzinfo=dt.timezone.utc).timestamp()
        os.utime(note, (moment, moment))
        return path

    def test_a_folder_name_does_not_make_the_time_of_a_copy_one_of_the_evidence(self) -> None:
        for name in ("media/copy", "mnt/copy", "Mounts", "volumes/copy", "ewf-case/copy", "NewFolder", "media/e01 copy"):
            with self.subTest(name):
                files = run_files_scan(self.folder(name))
                row, = files["candidates"]
                self.assertEqual((files["time_provenance"]["input_kind"], row["fs_modified_at"]), ("folder", None))
                self.assertEqual(row["source_file_mtime"], GIVEN)

    def test_a_connected_volume_keeps_its_times(self) -> None:
        top = self.folder("mnt/evidence")
        below = top / "Users"
        below.mkdir()
        for path, read_only, device, kind in (
            (top, False, "", "mounted-image"),
            (below, False, "", "folder"),
            (below, True, "", "mounted-image"),
            (below, False, "/dev/loop0", "mounted-image"),
            (below, False, "/dev/sdb1", "folder"),
        ):
            with (
                self.subTest(path=path.name, read_only=read_only, device=device),
                mock.patch.object(connected_volume.os.path, "ismount", lambda path: Path(path) in {top, Path(top.anchor)}),
                mock.patch.object(connected_volume, "_is_read_only", lambda _top, answer=read_only: answer),
                mock.patch.object(connected_volume, "_device", lambda _top, answer=device: answer),
            ):
                self.assertEqual(resolve_input_root(path).kind, kind)
                if path == top:
                    self.assertEqual(run_files_scan(top)["candidates"][0]["fs_modified_at"], GIVEN)
        self.assertEqual(resolve_input_root(top, kind="mounted-image").kind, "mounted-image")

    def test_a_time_on_fat_is_the_stored_wall_clock_without_a_zone(self) -> None:
        root = self.folder("usb")
        note = root / "note.txt"
        with on_fat():
            row, = run_files_scan(root, input_kind="mounted-image")["candidates"]
            self.assertEqual((row["fs_modified_at"], row["modified_at"], row["fs_timezone"]), (WALL, WALL, "local-unknown"))
            self.assertEqual(len(row["fs_accessed_at"]), 10)
            document, = run_docs_search(root, ["fraud"], input_kind="mounted-image")["candidates"]
            self.assertEqual(document["modified_at"], WALL)
            with evidence_of("live"):
                self.assertEqual(file_modified(note)[:2], (WALL, "local-unknown"))
                self.assertEqual(folder_modified(root).timezone, "local-unknown")
                page = webshell_timeline_correlation(note, note.stat(), {"first_seen": "2024-01-05T01:00:00Z"})
                self.assertEqual((page["source_modified_at"], page["relation"]), (WALL, "file-time-zone-undetermined"))
                self.assertEqual(len(str(page["source_accessed_at"])), 10)
                self.assertNotIn("+", str(page["source_metadata_changed_at"]))
            with evidence_of("folder"):
                self.assertEqual(file_modified(note)[:2], (GIVEN, ""))
            copy, = run_files_scan(root, input_kind="folder")["candidates"]
            self.assertEqual((copy["source_file_mtime"], copy.get("fs_timezone")), (GIVEN, None))
        with evidence_of("live"):
            self.assertEqual(file_modified(note)[:2], (GIVEN, ""))

    def test_a_missing_fat_time_is_not_a_date(self) -> None:
        self.assertEqual(connected_volume.fat_time("1601-01-01T00:00:00+00:00", SHIFT), "")
        self.assertEqual(connected_volume.fat_time("1979-12-31T15:00:00+00:00", SHIFT), "1980-01-01T00:00:00")
        self.assertEqual(connected_volume.fat_time(None, SHIFT), "")

    def test_a_resumed_run_reads_a_fat_volume_again(self) -> None:
        root, output = self.folder("usb"), self.top / "out"
        source = resolve_input_root(root, kind="mounted-image")
        run_triage_mode(source, mode="fraud", output_dir=output)
        files = output / "rapidtriage-files.json"
        self.assertNotIn(WALL + '"', files.read_text(encoding="utf-8"))
        with on_fat():
            run_triage_mode(source, mode="fraud", output_dir=output, resume=True)
        self.assertIn(WALL + '"', files.read_text(encoding="utf-8"))
        events = run_timeline(root=root, files_inputs=[files])["events"]
        modified = {(event["timestamp"], event["timezone"]) for event in events if "file-modified" in event_types(event)}
        self.assertEqual(modified, {(WALL, "local-unknown")})

    def test_a_drive_that_is_not_there_is_no_connected_volume(self) -> None:
        with mock.patch.object(connected_volume.os.path, "ismount", side_effect=FileNotFoundError):
            self.assertEqual(resolve_input_root(self.top / "mnt" / "evidence").kind, "folder")

    @unittest.skipUnless(sys.platform == "linux", "the mount list of Linux")
    def test_a_volume_without_a_source_name_is_listed(self) -> None:
        lines = "36 25 0:32 / /mnt/a rw - tmpfs  rw\n37 25 8:17 / /mnt/b ro shared:1 - vfat /dev/sdb1 ro,tz=UTC\n"
        with mock.patch.object(connected_volume, "open", mock.mock_open(read_data=lines), create=True):
            found = [row[1:] for row in connected_volume._linux_mounts()]
        self.assertEqual(found, [("TMPFS", "", ["rw"]), ("VFAT", "/dev/sdb1", ["ro", "tz=UTC"])])

    @unittest.skipUnless(sys.platform == "win32", "the zone rule of Windows")
    def test_windows_undoes_the_bias_of_today(self) -> None:
        self.assertIsNone(connected_volume.fat_clock_shift(self.top))
        self.addCleanup(connected_volume._windows_shift.cache_clear)
        connected_volume._windows_shift.cache_clear()
        with mock.patch.object(connected_volume, "_volume", lambda _folder: ("FAT32", False)):
            self.assertEqual(connected_volume.fat_clock_shift(self.top), dt.timedelta(seconds=time.localtime().tm_gmtoff))

    @unittest.skipUnless(sys.platform == "linux", "the mount options of Linux")
    def test_linux_undoes_the_offset_the_volume_was_mounted_with(self) -> None:
        device = os.stat(self.top).st_dev
        self.addCleanup(connected_volume._posix_shift.cache_clear)
        for system, options, shift in (
            ("VFAT", ["ro", "time_offset=540"], SHIFT), ("VFAT", ["tz=UTC"], dt.timedelta()), ("EXT4", ["rw"], None), ("EXFAT", ["rw"], None)
        ):
            connected_volume._posix_shift.cache_clear()
            row = device, system, "/dev/sdb1", options
            with self.subTest(system, options=options), mock.patch.object(connected_volume, "_linux_mounts", lambda row=row: iter([row])):
                self.assertEqual(connected_volume.fat_clock_shift(self.top), shift)


if __name__ == "__main__":
    unittest.main()
