"""Files that exist on an NTFS image get the times of their MFT record in the file list and on the timeline."""

from __future__ import annotations

import json
import os
import struct
import tempfile
import unittest
from collections import Counter
from contextlib import closing
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

from rapidtriage.artifacts.windows.filesystem import usn_changes, usn_records
from rapidtriage.artifacts.windows.filesystem.provider import (
    collect_native_ntfs_artifacts,
)
from rapidtriage.core import e01_native
from rapidtriage.core import review_carryover as carry
from rapidtriage.core.case import create_or_update_case_payload, save_case_payload
from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.e01_extract_engine import (
    E01_EXTRACT_ENGINE_ENV,
    load_extract_extension,
)
from rapidtriage.core.e01_native import reference_engine_problem
from rapidtriage.core.extraction_failures.deleted_listing import deleted_log_path
from rapidtriage.core.extraction_failures.existing_listing import (
    ExistingListing,
    existing_log_path,
    open_existing_listing,
)
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.filetime import unix_ns_to_iso
from rapidtriage.core.timeline import run_timeline
from tests import ntfs_volume_gen as gen
from tests.ntfs_synthetic import usn_v2, usn_v3

TIME_KEYS = ("fs_created_at", "fs_modified_at", "fs_changed_at", "fs_accessed_at")
CREATE, DELETE, OLD, NEW, CLOSE = 0x100, 0x200, 0x1000, 0x2000, 0x80000000
JOURNAL_TIME = 133_485_408_000_000_007
JOURNAL_HOLE_CLUSTERS = 5


def iso(ticks: int) -> str:
    return unix_ns_to_iso((ticks - 116_444_736_000_000_000) * 100) or ""


def rename(old: str, new: str, frn: int, usn: int, build=usn_v2) -> bytes:
    steps = ((old, OLD), (new, NEW), (new, NEW | CLOSE))
    return b"".join(build(name, reason, frn, 7, usn + index, JOURNAL_TIME) for index, (name, reason) in enumerate(steps))


class JournalBuilder(gen.VolumeBuilder):
    """A volume with ``$Extend\\$UsnJrnl:$J`` behind a hole."""

    journal = b""

    def build_volume(self, label: str = "SYNTHETIC") -> bytes:
        clusters = -(-len(self.journal) // gen.CLUSTER)
        first = self.alloc(clusters)
        self.write_runs([(first, clusters)], self.journal)
        size = JOURNAL_HOLE_CLUSTERS * gen.CLUSTER + len(self.journal)
        number = self.next_record + 10
        times = (gen.BASE_TIME,) * 4
        self.extra_records[number] = gen.mft_record(
            number,
            [
                gen.resident_attr(0x10, gen.standard_information(times), instance=0),
                gen.resident_attr(0x30, gen.file_name_value(gen.file_ref(11), "$UsnJrnl", 1, times), instance=1),
                gen.nonresident_attr(0x80, [(None, JOURNAL_HOLE_CLUSTERS), (first, clusters)], size, name="$J", instance=2),
            ],
            flags=1,
        )
        return super().build_volume(label)


def engines() -> list[str]:
    found = [] if load_extract_extension()[0] is None else ["rust"]
    return found if reference_engine_problem() else [*found, "python"]


def extract(image: Path, stage: Path, engine: str, **options: object):
    with patch.dict(os.environ, {E01_EXTRACT_ENGINE_ENV: engine}):
        return extract_raw_image_to_directory(image, stage, tool_resolver=lambda _name: None, **options)


def listed(root: Path, **options: object) -> dict[str, dict[str, object]]:
    payload = run_files_scan(root, inventory_all_files=True, **options)
    return {row["relative_path"]: row for row in (*payload["candidates"], *payload["inventory"])}


@unittest.skipUnless(engines(), "no NTFS engine in this environment")
class ExistingFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.base = Path(temporary.name).resolve()
        builder = JournalBuilder(seed=11)
        builder.journal = rename("제안서.docx", "풍경.png", 77, 1000)
        docs = builder.makedirs("Users", "carol", "Documents")
        renamed = builder.add_file(docs, "옮긴 뒤 수정.docx", b"edited after the move")
        builder.entries[renamed].times = (gen.BASE_TIME + 1, gen.BASE_TIME + 12, gen.BASE_TIME + 23, gen.BASE_TIME + 34)
        cls.image = cls.base / "disk.raw"
        gen.build_disk_image(cls.image, bulk_files=16, bulk_dirs=2, builder=builder, collisions=True, case_twins=True)
        cls.builder = builder
        cls.results = {engine: extract(cls.image, cls.base / engine, engine) for engine in engines()}
        cls.result = next(iter(cls.results.values()))
        cls.root = cls.result.extract_dir
        cls.log = existing_log_path(cls.root.parent)

    def test_every_existing_file_has_the_times_of_its_own_record(self) -> None:
        for engine, result in self.results.items():
            rows = listed(result.extract_dir)
            existing = {name: row for name, row in rows.items() if row["is_deleted"] is False and ":" not in name}
            with self.subTest(engine):
                self.assertGreater(len(existing), 100)
                self.assertEqual({row["modified_at_origin"] for row in rows.values()}, {"listing"})
                for name, row in existing.items():
                    entry = self.builder.entries.get(row["mft_ref"] if "mft_ref" in row else row["recovery"]["mft_ref"])
                    if entry is None:
                        self.assertEqual(name, "$Extend/$UsnJrnl/$J")
                        continue
                    created, modified, changed, accessed = map(iso, entry.times)
                    self.assertEqual([row[key] for key in TIME_KEYS], [created, modified, changed, accessed], name)
                    self.assertEqual((row["modified_at"], row["source_file_mtime"]), (modified, modified), name)
                    fn_times = [row[key] for key in ("fn_created_at", "fn_modified_at", "fn_mft_modified_at", "fn_accessed_at")]
                    self.assertEqual(fn_times, [iso(ticks + 11) for ticks in entry.times], name)
                    self.assertEqual(row["fn_times_differ_ko"], "만든 시각, 수정 시각, 파일 정보 변경 시각, 접근 시각")
                    if entry.layout in ("auto", "fragmented") and entry.record >= gen.FIRST_USER_RECORD:
                        self.assertEqual((result.extract_dir / name).read_bytes(), entry.data, name)

    def test_names_the_output_drive_or_the_name_rules_changed(self) -> None:
        rows = listed(self.root)
        tagged = [name for name in rows if "~mft" in name]
        self.assertTrue(tagged)
        docs = "Users/alice/Documents"
        self.assertIn(f"{docs}/weird_name_.txt", rows)
        self.assertTrue(any(name.startswith(f"{docs}/xxx") for name in rows))
        self.assertEqual(rows[f"{docs}/hardlink-a.txt"]["fs_created_at"], rows["Users/bob/Documents/hardlink-b.txt"]["fs_created_at"])
        self.assertNotIn(f"{docs}/QUARTE~1.DOC", rows)

    def test_the_log_has_folders_reparse_points_sizes_and_the_times_of_the_name(self) -> None:
        with self.log.open(encoding="utf-8") as lines:
            next(lines)
            rows = {row["source_path"]: row for row in map(json.loads, lines)}
        self.assertTrue(rows["Users/alice/Documents"]["folder"])
        self.assertEqual(rows["Users/All Users"]["attributes"], 0x416)
        self.assertEqual(rows["Users/alice/Documents/attrlist.bin"]["size"], 9 * gen.CLUSTER + 123)
        moved = rows["Users/carol/Documents/옮긴 뒤 수정.docx"]
        entry = self.builder.entries[moved["record"]]
        self.assertEqual((moved["sequence"], moved["created"], moved["size"]), (1, iso(entry.times[0]), len(entry.data)))
        names = ("created", "modified", "changed", "accessed")
        self.assertEqual(moved["name_times"], {name: iso(ticks + 11) for name, ticks in zip(names, entry.times)})
        self.assertEqual(rows["$Extend/$UsnJrnl:$J"]["size"], JOURNAL_HOLE_CLUSTERS * gen.CLUSTER + len(self.builder.journal))
        self.assertNotIn("Users/alice/Documents/broken-fixup.bin", rows)
        self.assertEqual(self.result.recovered_root_manifest["existing_files"]["counts"]["unreadable"], 1)

    def with_log(self, body: bytes | None) -> dict[str, dict[str, object]]:
        kept = self.log.read_bytes()
        try:
            self.log.unlink()
            if body is not None:
                self.log.write_bytes(body)
            return listed(self.root)
        finally:
            self.log.write_bytes(kept)

    def test_without_the_log_the_copies_keep_saying_that_they_are_copies(self) -> None:
        rows = self.with_log(None)
        existing = [row for name, row in rows.items() if row["is_deleted"] is False and ":" not in name]
        self.assertEqual({(row["modified_at_origin"], row["fs_modified_at"]) for row in existing}, {("acquisition-copy", None)})

    def test_a_log_that_was_cut_short_gives_the_files_it_names(self) -> None:
        lines = self.log.read_bytes().splitlines(keepends=True)
        half = len(lines) // 2
        rows = self.with_log(b"".join(lines[:half]) + lines[half][:40])
        names = {json.loads(line)["output_path"] for line in lines[1:half]}
        for name, row in rows.items():
            if row["is_deleted"] is False and ":" not in name:
                self.assertEqual(row["modified_at_origin"], "listing" if name in names else "acquisition-copy", name)
        self.assertEqual(open_existing_listing(self.base / "elsewhere" / "fs").find("a"), None)

    def test_a_deleted_file_log_without_the_times_of_the_name_gives_none(self) -> None:
        log = deleted_log_path(self.root.parent)
        kept = log.read_bytes()
        head, *lines = kept.decode("utf-8").splitlines()
        row = next(row for row in map(json.loads, lines) if "name_times" in row)
        shown = listed(self.root)[row["output_path"]]
        self.assertEqual(shown["fn_created_at"], row["name_times"]["created"])
        unnamed = {**row, "path_state": "unnamed"}
        del row["name_times"], unnamed["name_times"]
        try:
            log.write_text(f"{head}\n{json.dumps(unnamed)}\n", encoding="utf-8")
            nameless = listed(self.root)[row["output_path"]]
        finally:
            log.write_bytes(kept)
        self.assertEqual((nameless["is_deleted"], nameless["fs_created_at"]), (True, shown["fs_created_at"]))
        self.assertFalse([key for key in nameless if key.startswith("fn_")])
        old = {**json.loads(head), "log": "deleted-files-v1"}
        try:
            log.write_text(f"{json.dumps(old)}\n{json.dumps(row)}\n", encoding="utf-8")
            older = listed(self.root)[row["output_path"]]
        finally:
            log.write_bytes(kept)
        self.assertEqual((older["is_deleted"], older["fs_created_at"]), (True, shown["fs_created_at"]))
        self.assertFalse([key for key in older if key.startswith("fn_")])

    def test_a_path_two_records_claim_is_left_without_times(self) -> None:
        path = self.base / "ambiguous.jsonl"
        rows = [("a/x.txt", 1), ("a/x.txt", 2), ("A/Case.txt", 3), ("a/case.txt", 4), ("a/twice.txt", 5), ("a/twice.txt", 5)]
        lines = [{"log": "existing-files-v1"}, *({"output_path": name, "record": record} for name, record in rows)]
        path.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
        with closing(ExistingListing(path.open("rb"))) as listing:
            found = [(row or {}).get("record") for row in map(listing.find, ("a/x.txt", "A/Case.txt", "a/case.txt", "a/CASE.txt", "a/twice.txt"))]
        self.assertEqual(found, [None, 3, 4, None, 5])

    def test_the_timeline_has_each_time_of_a_file_once(self) -> None:
        payload = run_files_scan(self.root, inventory_all_files=True)
        files, artifacts = self.base / "files.json", self.base / "artifacts.json"
        files.write_text(json.dumps(payload), encoding="utf-8")
        rows = [record.to_dict() for record in collect_native_ntfs_artifacts(self.root)]
        artifacts.write_text(json.dumps({"command": "artifacts", "kind": "windows-filesystem", "artifacts": rows}), encoding="utf-8")
        timeline = run_timeline(root=self.root, files_inputs=[files], docs_inputs=[self.docs()], artifacts_inputs=[artifacts])
        shown = {event["path"] for event in timeline["events"] if event["source"] == "files"}
        self.assertEqual(shown, {row["path"] for row in payload["candidates"]})
        by_record = {row["recovery"].get("mft_ref"): row for row in payload["candidates"]}
        repeated = [
            event
            for event in timeline["events"]
            if event["event_type"].startswith("artifact-mft-record-si")
            and int(rows[event["details"]["source_record"]["row_index"]]["details"]["record_number"]) in by_record
        ]
        self.assertEqual(repeated, [])
        report = next(row for row in payload["candidates"] if row["name"] == "보고서.hwp")
        events = {event["timestamp_kind"]: event for event in timeline["events"] if event["path"] == report["path"]}
        self.assertLessEqual({"created", "modified", "accessed", "mft-changed"}, set(events))
        self.assertEqual(events["modified"]["timestamp"], report["fs_modified_at"])
        self.assertEqual(events["modified"]["details"]["also_in"][0]["artifact_type"], "mft-record")
        links = [event for event in timeline["events"] if Path(event["path"]).name.startswith("hardlink-")]
        self.assertEqual(Counter(Path(event["path"]).name for event in links if event["timestamp_kind"] == "created"), {"hardlink-a.txt": 1, "hardlink-b.txt": 1})

    def docs(self) -> Path:
        path = self.base / "docs.json"
        path.write_text(json.dumps({"command": "docs", "candidates": []}), encoding="utf-8")
        return path

    def test_a_date_bound_is_compared_with_the_recorded_time(self) -> None:
        copy = self.root / "Users/alice/Documents/보고서.hwp"
        kept = copy.stat()
        try:
            os.utime(copy, None)
            early = listed(self.root, modified_before="2021-01-01")
        finally:
            os.utime(copy, ns=(kept.st_atime_ns, kept.st_mtime_ns))
        self.assertNotIn("inventory_only", early["Users/alice/Documents/보고서.hwp"])

    def test_deleted_files_pass_the_folder_filter_of_a_recovery_run(self) -> None:
        payload = run_files_scan(self.root, path_contains=["recycle"], keep_deleted_files=True)
        names = {row["name"].partition("-")[2] or row["name"] for row in payload["candidates"]}
        self.assertLessEqual({"$IABC123.txt", "deleted-report.pdf", "deleted-small.txt"}, names)
        self.assertNotIn("보고서.hwp", names)

    def test_files_past_the_limit_are_disclosed_and_not_listed(self) -> None:
        with patch.dict(os.environ, {e01_native.NATIVE_MAX_EXTRACT_FILES_ENV: "70"}):
            result = extract(self.image, self.base / "limited", engines()[0])
        rows = listed(result.extract_dir)
        self.assertTrue(result.recovered_root_manifest["native_extraction_stats"]["truncated"])
        self.assertTrue(any("상한 70개" in text for text in result.warnings))
        self.assertTrue(all(Path(row["path"]).is_file() for name, row in rows.items() if ":" not in name and not row["is_deleted"]))
        self.assertEqual({row["modified_at_origin"] for row in rows.values()}, {"listing"})

    def test_the_change_journal_is_where_the_collector_looks(self) -> None:
        for engine, result in self.results.items():
            with self.subTest(engine):
                copy = result.extract_dir / "$Extend/$UsnJrnl/$J"
                self.assertEqual(copy.read_bytes(), self.builder.journal)
                facts = result.recovered_root_manifest["usn_journal"]
                self.assertEqual((facts["status"], facts["first_stored_offset"]), ("extracted", JOURNAL_HOLE_CLUSTERS * gen.CLUSTER))
        names = [row.details["file_name"] for row in collect_native_ntfs_artifacts(self.root) if row.artifact_type == "usn-record"]
        self.assertEqual(names, ["제안서.docx", "풍경.png", "풍경.png"])

    def test_a_journal_that_does_not_fit_is_said(self) -> None:
        with patch.object(e01_native.ExtractSpaceGuard, "allows", lambda _guard, size: size != gen.CLUSTER):
            result = extract(self.image, self.base / "full", engines()[0])
        self.assertFalse((result.extract_dir / "$Extend/$UsnJrnl/$J").exists())
        self.assertTrue(any("$UsnJrnl" in text and "여유 공간" in text for text in result.warnings), result.warnings)

    def test_a_verdict_follows_to_a_row_with_file_name_times(self) -> None:
        new = run_files_scan(self.root)
        old = json.loads(json.dumps(new))
        for row in old["candidates"]:
            for key in [key for key in row if key.startswith("fn_")]:
                del row[key]
        self.assert_verdict_carried(old, new, "names")

    def test_a_verdict_on_a_file_listed_by_its_copy_follows_to_the_new_row(self) -> None:
        new = run_files_scan(self.root)
        self.log.replace(self.log.with_suffix(".kept"))
        try:
            old = run_files_scan(self.root)
        finally:
            self.log.with_suffix(".kept").replace(self.log)
        self.assert_verdict_carried(old, new, "copy")

    def assert_verdict_carried(self, old: dict[str, object], new: dict[str, object], name: str) -> None:
        folders = [self.base / folder for folder in (f"{name}-original", f"{name}-replay")]
        for folder, payload in zip(folders, (old, new)):
            folder.mkdir()
            payload["candidates"].reverse()
            (folder / "files.json").write_text(json.dumps(payload), encoding="utf-8")
        position = next(index for index, row in enumerate(old["candidates"]) if row["name"] == "보고서.hwp")
        case = folders[0] / carry.CASE_JSON_FILE_NAME
        save_case_payload(case, create_or_update_case_payload(
            case, source_path=folders[0] / "files.json", source_pointer=f"/candidates/{position}", note="본 파일",
            review_status="relevant", include_in_report=True,
        ))
        record = carry.carry_review_decisions(
            original_output=folders[0], recorded_output_dir=str(folders[0]), recorded_root=str(self.root),
            replay_output=folders[1], replay_summary={"root": str(self.root)},
        )
        self.assertEqual(record["summary"]["case_bookmarks"], {"found": 1, "carried": 1, "not_carried": 0}, record["case_bookmarks"])


@unittest.skipUnless(engines(), "no NTFS engine in this environment")
class SecondPartitionTests(unittest.TestCase):
    def test_the_times_are_those_of_the_chosen_partition(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder).resolve()
            volumes, table, start = [], bytearray(gen.PARTITION_SECTOR * gen.SECTOR), gen.PARTITION_SECTOR
            for index, shift in enumerate((0, 10**12)):
                builder = gen.VolumeBuilder(seed=index + 1)
                number = builder.add_file(builder.makedirs("Users"), "같은 이름.txt", b"volume %d" % index)
                builder.entries[number].times = tuple(gen.BASE_TIME + shift + step for step in (1, 2, 3, 4))
                volumes.append(volume := builder.build_volume())
                entry = bytearray(16)
                entry[4] = 7
                struct.pack_into("<II", entry, 8, start, len(volume) // gen.SECTOR)
                table[0x1BE + 16 * index : 0x1CE + 16 * index] = entry
                second, start = start, start + len(volume) // gen.SECTOR
            table[510:512] = b"\x55\xaa"
            image = base / "two.raw"
            image.write_bytes(bytes(table) + b"".join(volumes))
            result = extract(image, base / "stage", engines()[0], partition_start_sector=second)
            row = listed(result.extract_dir)["Users/같은 이름.txt"]
            self.assertEqual(row["fs_modified_at"], iso(gen.BASE_TIME + 10**12 + 2))


class LaterChangeTests(unittest.TestCase):
    def find(self, body: bytes, start: int = 0, folders: dict[int, tuple[int, str]] | None = None) -> usn_changes.LaterChanges:
        """``folders``: record number to parent and name, as the $MFT of the volume has them."""
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "$J"
            path.write_bytes(body)
            mft = Path(folder) / "$MFT" if folders else None
            if mft:
                mft.write_bytes(self.table(folders))
            return usn_changes.find_later_changes(path, start, mft)

    @staticmethod
    def table(folders: dict[int, tuple[int, str]]) -> bytes:
        return b"".join(
            gen.mft_record(number, [
                gen.resident_attr(0x30, gen.file_name_value(gen.file_ref(folders[number][0]), folders[number][1], 1, (gen.BASE_TIME,) * 4))
            ], flags=3) if number in folders else bytes(gen.RECORD)
            for number in range(max(folders) + 1)
        )

    def test_renames_of_user_files_are_found_across_pages_versions_and_damage(self) -> None:
        body = rename("보고서.HWP", "사진.jpg", 1, 100).ljust(4096, b"\x00")
        body += rename("a.tmp", "b.dll", 2, 200) + b"\xff" * 24 + rename("c.tmp", "표.xlsx", 3, 300, usn_v3)
        body += usn_v2("끝나지 않은.docx", OLD, 4, 5, 400, JOURNAL_TIME)
        found = self.find(body)
        self.assertEqual((found.renames, found.renames_to_list), (3, 2))
        self.assertEqual([record["file_name"] for record in found.listed], ["보고서.HWP", "사진.jpg", "c.tmp", "표.xlsx"])
        self.assertEqual([body[record["record_offset"]] for record in found.listed], [record["record_length"] for record in found.listed])
        self.assertIn("3건", " ".join(found.notes()))
        self.assertEqual(self.find(body, start=4096).renames_to_list, 1)

    def test_a_record_cut_by_the_read_size_is_read_whole(self) -> None:
        body = b"".join(rename(f"문서{index}.docx", f"그림{index}.png", index + 1, index * 1000) for index in range(1200))
        with patch.object(usn_changes, "NATIVE_SCAN_LIMIT", 70_000):
            found = self.find(body)
        self.assertEqual((found.renames, len(found.listed)), (1200, 2400))

    def test_the_newest_are_kept_and_the_rest_counted(self) -> None:
        body = b"".join(rename(f"{index}.docx", f"{index}.png", index + 1, index * 1000) for index in range(5))
        with patch.object(usn_changes, "RENAME_LIMIT", 2):
            found = self.find(body)
            self.assertIn("5건을 골라 2건까지만", " ".join(found.notes()))
        self.assertEqual([record["file_name"] for record in found.listed], ["3.docx", "3.png", "4.docx", "4.png"])
        self.assertEqual(found.renames_to_list, 5)

    FOLDERS: ClassVar[dict[int, tuple[int, str]]] = {
        20: (5, "Users"), 21: (20, "kim"), 22: (21, "Desktop"), 23: (21, "AppData"), 24: (23, "Temp"), 25: (5, "Windows"), 26: (22, "new name"),
    }

    @staticmethod
    def event(name: str, reasons: tuple[int, ...], frn: int, parent: int, usn: int, **options: int) -> bytes:
        return b"".join(
            usn_v2(name, reason, gen.file_ref(frn), gen.file_ref(parent), usn + index, JOURNAL_TIME, **options) for index, reason in enumerate(reasons)
        )

    def test_a_creation_and_a_deletion_are_one_row_each_in_their_folder(self) -> None:
        body = self.event("setup.exe", (CREATE, CREATE | 2, CREATE | 2 | CLOSE), 90, 22, 100)
        body += self.event("setup.exe", (DELETE | CLOSE,), 90, 22, 200)
        body += self.event("once.tmp", (CREATE | DELETE | CLOSE,), 91, 22, 300)
        found = self.find(body, folders=self.FOLDERS)
        self.assertEqual((found.created, found.deleted, found.events_to_list), (2, 2, 3))
        self.assertEqual(
            [(row["event_path"], row["reason_flags"]) for row in found.listed],
            [
                ("\\Users\\kim\\Desktop\\setup.exe", ["FILE_CREATE"]),
                ("\\Users\\kim\\Desktop\\setup.exe", ["FILE_DELETE", "CLOSE"]),
                ("\\Users\\kim\\Desktop\\once.tmp", ["FILE_CREATE", "FILE_DELETE", "CLOSE"]),
            ],
        )
        self.assertIn("생성이 2건, 삭제가 2건", " ".join(found.notes()))

    def test_the_folder_is_the_one_of_the_moment(self) -> None:
        directory = {"attributes": 0x10}
        body = self.event("a.bin", (CREATE,), 90, 26, 100)
        body += self.event("old name", (OLD,), 26, 22, 200, **directory) + self.event("new name", (NEW, NEW | CLOSE), 26, 22, 201, **directory)
        body += self.event("b.bin", (CREATE,), 91, 26, 300)
        body += self.event("gone", (CREATE, CREATE | CLOSE), 95, 22, 400, **directory)
        body += self.event("c.bin", (DELETE | CLOSE,), 92, 95, 500) + self.event("gone", (DELETE | CLOSE,), 95, 22, 600, **directory)
        body += self.event("lost.docx", (DELETE | CLOSE,), 93, 77, 700)
        places = {row["file_name"]: row.get("event_path") for row in self.find(body, folders=self.FOLDERS).listed}
        self.assertEqual(places["a.bin"], "\\Users\\kim\\Desktop\\old name\\a.bin")
        self.assertEqual(places["b.bin"], "\\Users\\kim\\Desktop\\new name\\b.bin")
        self.assertEqual(places["c.bin"], "\\Users\\kim\\Desktop\\gone\\c.bin")
        self.assertEqual(places["lost.docx"], "")

    def test_the_start_of_a_journal_has_the_folder_of_the_moment_too(self) -> None:
        directory = {"attributes": 0x10}
        body = self.event("keep.docx", (CREATE, CREATE | CLOSE), 90, 26, 100)
        body += self.event("old name", (OLD,), 26, 22, 200, **directory) + self.event("new name", (NEW, NEW | CLOSE), 26, 22, 201, **directory)
        body += self.event("after.docx", (CREATE | CLOSE,), 91, 26, 300)
        body += self.event("c.docx", (DELETE | CLOSE,), 92, 95, 500) + self.event("gone", (DELETE | CLOSE,), 95, 22, 600, **directory)
        body += self.event("lost.docx", (DELETE | CLOSE,), 93, 77, 700)
        desktop = "\\Users\\kim\\Desktop\\"
        expected = {
            "keep.docx": {f"{desktop}old name\\keep.docx"}, "old name": {f"{desktop}old name"}, "new name": {f"{desktop}new name"},
            "after.docx": {f"{desktop}new name\\after.docx"}, "c.docx": {f"{desktop}gone\\c.docx"}, "gone": {f"{desktop}gone"}, "lost.docx": {"lost.docx"},
        }
        for limit in (5000, 2):
            with self.subTest(limit=limit), tempfile.TemporaryDirectory() as folder, patch.object(usn_records.parse_usn_record_scan, "__kwdefaults__", {
                **usn_records.parse_usn_record_scan.__kwdefaults__, "record_limit": limit,
            }):
                (Path(folder) / "$MFT").write_bytes(self.table(self.FOLDERS))
                (Path(folder) / "$J").write_bytes(body)
                rows = [record.details for record in collect_native_ntfs_artifacts(Path(folder))]
            places: dict[str, set[object]] = {}
            for row in rows:
                if row["parser"] == "windows-usn-native":
                    places.setdefault(row["file_name"], set()).add(row["file_path"])
                    self.assertIn(row["usn_bounded_mft_path"]["path_candidate"], ("", row["file_path"]))
            self.assertLessEqual({"keep.docx"}, set(places))
            self.assertEqual(places, {name: expected[name] for name in places})
            if limit == 5000:
                self.assertEqual(places, expected)
                inventory = next(row for row in rows if row["parser"] == "windows-usn-native-inventory")
                self.assertNotIn("new name\\\\keep.docx", json.dumps(inventory["usn_replay_inventory_profile"]))

    def test_a_rename_across_the_end_of_the_scanned_part_is_whole(self) -> None:
        body = self.event("a.docx", (OLD,), 90, 22, 100) + self.event("b.docx", (NEW, NEW | CLOSE), 90, 22, 101)
        for limit in (1, 2, 3):
            with self.subTest(limit=limit), tempfile.TemporaryDirectory() as folder, patch.object(usn_records.parse_usn_record_scan, "__kwdefaults__", {
                **usn_records.parse_usn_record_scan.__kwdefaults__, "record_limit": limit,
            }):
                (Path(folder) / "$MFT").write_bytes(self.table(self.FOLDERS))
                (Path(folder) / "$J").write_bytes(body)
                rows = [record.details["file_name"] for record in collect_native_ntfs_artifacts(Path(folder)) if record.artifact_type == "usn-record"]
            self.assertEqual(rows, ["a.docx", "b.docx", "b.docx"][: max(limit, 2)])

    def test_system_and_temporary_folders_are_counted_and_app_data_gives_way(self) -> None:
        body = self.event("first.bin", (CREATE,), 80, 22, 1)
        for index, (name, parent) in enumerate((("w.docx", 25), ("t.docx", 24), ("x.bin", 23), ("y.docx", 23), ("z.docx", 23)), start=1):
            body += self.event(name, (CREATE,), 80 + index, parent, 10 * index)
        found = self.find(body, folders=self.FOLDERS)
        self.assertEqual([row["file_name"] for row in found.listed], ["first.bin", "y.docx", "z.docx"])
        self.assertEqual(found.created, 6)
        body += self.event("payload.exe", (OLD,), 90, 22, 900) + self.event("q", (NEW, NEW | CLOSE), 90, 22, 901)
        body += self.event("a.exe", (OLD,), 91, 25, 910) + self.event("b", (NEW, NEW | CLOSE), 91, 25, 911)
        self.assertEqual([row["file_name"] for row in self.find(body, folders=self.FOLDERS).listed][3:], ["payload.exe", "q"])
        with patch.object(usn_changes, "FILE_EVENT_LIMIT", 2):
            found = self.find(body, folders=self.FOLDERS)
            self.assertIn("2건까지만", " ".join(found.notes()))
        self.assertEqual([row["file_name"] for row in found.listed][:2], ["first.bin", "z.docx"])


if __name__ == "__main__":
    unittest.main()
