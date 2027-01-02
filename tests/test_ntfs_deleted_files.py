"""Deleted files recovered from NTFS images are listed as deleted, with what the volume still says about them."""

from __future__ import annotations

import io
import json
import struct
import subprocess
import tempfile
import unittest
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem import collect_recycle_bin_artifacts
from rapidtriage.core import e01_native
from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.e01_native.ntfs_deleted import DeletedFiles
from rapidtriage.core.e01_native.ntfs_streams import NtfsMetadataStreams
from rapidtriage.core.extraction_failures import (
    parse_fls_listing_bytes,
    run_extraction_gap_recovery,
)
from rapidtriage.core.extraction_failures.deleted_listing import deleted_log_path
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.filetime import unix_ns_to_iso
from rapidtriage.core.ntfs_unalloc import open_unallocated_image
from rapidtriage.core.timeline.file_events import iter_file_events
from tests import ntfs_volume_gen as gen

FILETIME_EPOCH_TICKS = 116_444_736_000_000_000
ERASED = 10_000
CLUSTER = gen.CLUSTER


def no_tools(_name: str) -> None:
    return None


def iso(ticks: int) -> str:
    return unix_ns_to_iso((ticks - FILETIME_EPOCH_TICKS) * 100) or ""


class BitmapCoverageTests(unittest.TestCase):
    def test_mft_bitmap_must_cover_the_table_with_stored_bits(self) -> None:
        builder = gen.VolumeBuilder()
        builder.add_file(builder.root, "보고서.txt", b"abc")
        whole = builder.build_volume()
        record = struct.unpack_from("<Q", whole, 0x30)[0] * CLUSTER
        attr = whole.index(b"\xb0\0\0\0", record, record + gen.RECORD)
        runs = attr + struct.unpack_from("<H", whole, attr + 0x20)[0]
        for damage in ("none", "uninitialized", "sparse", "short", "missing first run"):
            with self.subTest(damage=damage), tempfile.TemporaryDirectory() as folder:
                raw = bytearray(whole)
                if damage == "uninitialized":
                    struct.pack_into("<Q", raw, attr + 0x38, 1)
                elif damage == "sparse":
                    raw[runs : runs + 4] = gen.encode_runs([(None, 1)]).ljust(4, b"\0")
                elif damage == "short":
                    struct.pack_into("<QQ", raw, attr + 0x30, 1, 1)
                elif damage == "missing first run":
                    struct.pack_into("<Q", raw, attr + 0x10, 1)
                volume = NtfsMetadataStreams(io.BytesIO(raw))
                table = io.BytesIO(volume.read_mft(0, volume.mft_size))
                files = DeletedFiles(volume, table, Path(folder), lambda *_: None)
                list(files.rows())
                self.assertEqual(files.records_not_in_place(), (0, damage == "none"))

    def test_only_stored_bitmap_bits_can_identify_free_or_reused_clusters(self) -> None:
        builder = gen.VolumeBuilder()
        first = builder.add_file(builder.root, "이전.txt", b"A" * CLUSTER, deleted=True)
        builder.add_file(builder.root, "현재.txt", b"B" * (8 * CLUSTER))
        last = builder.add_file(builder.root, "삭제.hwp", b"C" * (3 * CLUSTER), deleted=True)
        builder.entries[last].reused_clusters = 2
        whole = builder.build_volume()
        record = struct.unpack_from("<Q", whole, 0x30)[0] * CLUSTER + 6 * gen.RECORD
        data = record + whole[record : record + gen.RECORD].index(b"\x80\0\0\0")
        runs = data + struct.unpack_from("<H", whole, data + 0x20)[0]
        with tempfile.TemporaryDirectory() as folder:
            image = Path(folder) / "disk.raw"
            for damage in ("uninitialized", "sparse"):
                with self.subTest(damage):
                    raw = bytearray(whole)
                    if damage == "uninitialized":
                        struct.pack_into("<Q", raw, data + 0x38, 5)
                    else:
                        raw[runs : runs + 4] = gen.encode_runs([(None, 4)]).ljust(4, b"\0")
                    image.write_bytes(raw)
                    volume = NtfsMetadataStreams(io.BytesIO(raw))
                    table = io.BytesIO(volume.read_mft(0, volume.mft_size))
                    rows = DeletedFiles(volume, table, Path(folder), lambda *_: None).rows()
                    states = {row["record"]: row["content"] for row in rows}
                    usable = damage == "uninitialized"
                    self.assertEqual(states, {first: "free" if usable else "unknown", last: "unknown"})
                    with open_unallocated_image(image, work_dir=Path(folder), tool_resolver=no_tools) as source:
                        self.assertTrue(source.runs.truncated)
                        self.assertEqual(source.runs.free_clusters, 1 if usable else 0)

                    def padded_bitmap(command, output):
                        output.write_bytes(bytes(128))
                        return subprocess.CompletedProcess(command, 0, b"", b"")

                    with open_unallocated_image(
                        image, work_dir=Path(folder), tool_resolver=lambda _: "icat", stream_runner=padded_bitmap,
                    ) as source:
                        self.assertTrue(source.runs.truncated)
                        self.assertEqual(source.runs.free_clusters, 1 if usable else 0)


@unittest.skipIf(e01_native.ntfs_engine_choice()[0] is None, "no NTFS engine in this environment")
class NativeDeletedFileTests(unittest.TestCase):
    """One volume, extracted once: every deleted file below is a record of it."""

    @classmethod
    def setUpClass(cls) -> None:
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        base = Path(temporary.name)
        builder = gen.VolumeBuilder(seed=3)
        docs = builder.makedirs("Users", "carol", "Documents")

        def deleted(name: str, data: bytes, *, folder: int = docs, **changes: object) -> int:
            number = builder.add_file(folder, name, data, deleted=True)
            entry = builder.entries[number]
            entry.sequence = 2
            for key, value in changes.items():
                setattr(entry, key, value)
            return number

        folder = builder.add_dir(docs, "지운 폴더", deleted=True)
        builder.entries[folder].sequence = 2
        taken = builder.add_dir(docs, "지금 쓰는 폴더")
        builder.entries[taken].sequence = 9
        cls.record = {
            "resident": deleted("견적서.txt", b"small body"),
            "free": deleted("계약서.docx", b"C" * (3 * CLUSTER)),
            "partly": deleted("도면.pptx", b"D" * (4 * CLUSTER), reused_clusters=1),
            "reused": deleted("사진.jpg", b"P" * (2 * CLUSTER), reused_clusters=2),
            "part-written": deleted("받던 파일.zip", b"Z" * (2 * CLUSTER), valid_size=100),
            "in-folder": deleted("안쪽.txt", b"inner", links=[gen.Link(folder, "안쪽.txt", parent_sequence=1)]),
            "parent-reused": deleted("밖.txt", b"outer", links=[gen.Link(taken, "밖.txt", parent_sequence=4)]),
            "parent-gone": deleted("고아.txt", b"orphan", links=[gen.Link(12, "고아.txt", parent_sequence=1)]),
            "erased": deleted("지운 시각.txt", b"wiped", times=(ERASED, ERASED, gen.BASE_TIME, ERASED)),
            "elsewhere": deleted("서버 기록.txt", b"log", folder=builder.makedirs("Windows")),
        }
        # WHY: a saved-over document leaves a deleted record of the same name, size and timestamp beside the existing one.
        again = builder.add_file(docs, "같은 이름.txt", b"existing one")
        cls.twin = deleted("같은 이름.txt", b"the old one!", times=builder.entries[again].times)
        cls.entries = builder.entries
        cls.names = {link.name: number for number, entry in builder.entries.items() for link in entry.links}
        source = base / "disk.raw"
        gen.build_disk_image(source, bulk_files=16, bulk_dirs=2, builder=builder)
        cls.result = extract_raw_image_to_directory(source, base / "stage", tool_resolver=no_tools)
        cls.root = cls.result.extract_dir
        cls.payload = run_files_scan(cls.root, inventory_all_files=True)
        cls.rows = [*cls.payload["candidates"], *cls.payload["inventory"]]

    def row(self, key: str) -> dict[str, object]:
        folder = f"_deleted_mft/{self.record[key]}-"
        return next(row for row in self.rows if row["relative_path"].startswith(folder))

    def test_every_file_is_listed_as_deleted_or_existing(self) -> None:
        deleted = {row["relative_path"] for row in self.rows if row["is_deleted"] is True}
        in_folder = {row["relative_path"] for row in self.rows if row["relative_path"].startswith("_deleted_mft/")}
        # WHY: an NTFS folder index that was not updated still leads the walk to this deleted record.
        self.assertEqual(deleted, in_folder | {"Users/alice/Documents/stale-entry.tmp"})
        states = Counter(row["is_deleted"] for row in self.rows)
        self.assertEqual((states[None], states[True] > len(self.record), states[False] > 50), (0, True, True))

    def test_an_existing_file_with_a_deleted_twin_stays_existing(self) -> None:
        rows = {row["relative_path"]: row for row in self.rows if row["name"].endswith("같은 이름.txt")}
        self.assertEqual(
            {name: row["is_deleted"] for name, row in rows.items()},
            {"Users/carol/Documents/같은 이름.txt": False, f"_deleted_mft/{self.twin}-같은 이름.txt": True},
        )

    def test_the_indexed_copy_keeps_its_record_when_saved_versions_share_a_name_and_time(self) -> None:
        builder = gen.VolumeBuilder()
        folder = builder.makedirs("문서")
        name = "보고서.txt"
        first = builder.add_file(folder, name, b"aaa", deleted=True)
        second = builder.add_file(folder, name, b"bbb", deleted=True)
        created, _, changed, accessed = builder.entries[second].times
        builder.entries[second].times = (created, builder.entries[first].times[1], changed, accessed)
        builder.stale_index.append((first, gen.Link(folder, name)))
        replaced = builder.add_file(folder, "교체.txt", b"old", deleted=True)
        current = builder.add_file(folder, "교체.txt", b"new")
        builder.stale_index.append((replaced, gen.Link(folder, "교체.txt")))
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "disk.raw"
            image.write_bytes(builder.build_volume())
            root = extract_raw_image_to_directory(image, Path(tmp) / "stage", tool_resolver=no_tools).extract_dir
            payload = run_files_scan(root, inventory_all_files=True)
            rows = [*payload["candidates"], *payload["inventory"]]
            found = {
                Path(row["path"]).read_bytes(): (row["is_deleted"], row["recovery"].get("mft_ref"), row["fs_created_at"])
                for row in rows if row["relative_path"].startswith("문서/")
            }
            self.assertEqual(
                found,
                {
                    b"aaa": (True, first, iso(builder.entries[first].times[0])),
                    b"old": (True, replaced, iso(builder.entries[replaced].times[0])),
                    b"new": (False, current, iso(builder.entries[current].times[0])),
                },
            )

    def test_the_original_path_names_each_folder_that_is_still_known(self) -> None:
        docs = "Users/carol/Documents"
        expected = {
            "resident": (f"{docs}/견적서.txt", "complete", "deleted-entry"),
            "in-folder": (f"{docs}/지운 폴더/안쪽.txt", "complete", "deleted-entry"),
            "parent-reused": (
                f"(상위 폴더 {self.names['지금 쓰는 폴더']}번 기록이 다른 파일에 재사용됨)/밖.txt", "parent-reused", "orphan-record",
            ),
            "parent-gone": ("(상위 폴더 12번 기록 없음)/고아.txt", "parent-gone", "orphan-record"),
        }
        for key, facts in expected.items():
            with self.subTest(key):
                recovery = self.row(key)["recovery"]
                self.assertEqual(
                    (recovery["original_relative_path"], recovery["original_path_state"], recovery["candidate_kind"]), facts
                )
                self.assertEqual(recovery["mft_ref"], self.record[key])

    def test_the_times_are_those_of_the_record(self) -> None:
        row = self.row("free")
        created, modified, changed, accessed = self.entries[self.record["free"]].times
        self.assertEqual(
            (row["fs_created_at"], row["fs_modified_at"], row["fs_changed_at"], row["fs_accessed_at"]),
            (iso(created), iso(modified), iso(changed), iso(accessed)),
        )
        self.assertEqual((row["modified_at"], row["modified_at_origin"]), (iso(modified), "listing"))

    def test_times_wiped_before_the_deletion_are_shown_with_those_of_the_name(self) -> None:
        note = " ".join(self.row("erased")["recovery"]["limitations"])
        self.assertIn("초기화된 값", note)
        self.assertIn(iso(ERASED + 11), note)

    def test_content_another_file_uses_now_is_not_presented_as_the_deleted_file(self) -> None:
        expected = {
            "resident": ("resident", "deleted-entry", "high", "그대로 복구"),
            "free": ("free", "deleted-entry", "medium", "지금 비어 있습니다"),
            "partly": ("partly-reused", "partial-corrupt", "low", "4개 클러스터 가운데 1개"),
            "reused": ("reused", "partial-corrupt", "low", "이 파일의 것이 아닙니다"),
        }
        for key, (content, kind, confidence, text) in expected.items():
            with self.subTest(key):
                recovery = self.row(key)["recovery"]
                self.assertEqual(
                    (recovery["content_state"], recovery["candidate_kind"], recovery["confidence"]), (content, kind, confidence)
                )
                self.assertIn(text, recovery["limitations"][0])
        self.assertIn("전체를 지금 다른 파일이 쓰는 것이 1개, 일부를 쓰는 것이 1개", "\n".join(self.result.warnings))

    def test_bytes_past_the_written_part_are_not_the_files(self) -> None:
        recovery = self.row("part-written")["recovery"]
        self.assertEqual((recovery["candidate_kind"], recovery["confidence"]), ("deleted-entry", "medium"))
        self.assertIn("앞 100바이트뿐", " ".join(recovery["limitations"]))
        copy = Path(self.row("part-written")["path"]).read_bytes()
        self.assertEqual(copy, b"Z" * 100 + bytes(2 * CLUSTER - 100))

    def test_the_timeline_says_which_events_are_of_deleted_files(self) -> None:
        events = [event for event in iter_file_events(self.payload, self.root) if "계약서" in event["path"]]
        self.assertEqual({event["timestamp_kind"] for event in events}, {"created", "modified", "accessed", "mft-changed"})
        self.assertEqual({(event["details"]["is_deleted"], event["timezone"]) for event in events}, {(True, "UTC")})
        self.assertTrue(all(event["summary"].startswith("삭제된 파일 ") for event in events))
        self.assertEqual({event["details"]["original_path"] for event in events}, {"Users/carol/Documents/계약서.docx"})

    def scan_after(self, change: Callable[[Path], None]) -> dict[str, dict[str, object]]:
        """The file rows once ``change`` was made to the stage, which is put back afterwards."""
        kept = {path: path.read_bytes() for path in (deleted_log_path(self.root.parent), self.copy("free"))}
        try:
            change(self.root)
            payload = run_files_scan(self.root, inventory_all_files=True)
            return {row["relative_path"]: row for row in (*payload["candidates"], *payload["inventory"])}
        finally:
            for path, body in kept.items():
                path.write_bytes(body)

    def copy(self, key: str) -> Path:
        return next((self.root / "_deleted_mft").glob(f"{self.record[key]}-*"))

    def test_a_deleted_file_whose_content_was_not_written_keeps_its_name(self) -> None:
        name = f"_deleted_mft/{self.copy('free').name}"
        row = self.scan_after(lambda _root: self.copy("free").unlink())[name]
        self.assertEqual((row["is_deleted"], row["size"], row["recovery"]["recovered_size"]), (True, 3 * CLUSTER, 0))
        self.assertIn("내용은 추출하지 못했고", row["recovery"]["limitations"][0])

    def test_without_the_log_the_deleted_folder_is_still_deleted_and_nothing_else_is_claimed(self) -> None:
        rows = self.scan_after(lambda root: deleted_log_path(root.parent).unlink())
        states = {
            folder: {row["is_deleted"] for name, row in rows.items() if name.startswith("_deleted_mft/") is folder and ":" not in name}
            for folder in (True, False)
        }
        # WHY: the log of the existing files is still there; it does not name the one the stale NTFS folder index led to.
        self.assertEqual(states, {True: {True}, False: {False, None}})
        self.assertIsNone(rows["Users/alice/Documents/stale-entry.tmp"]["is_deleted"])

    def test_a_run_that_lists_one_folder_uses_the_same_record(self) -> None:
        payload = run_files_scan(self.root / "Users", inventory_all_files=True)
        rows = [*payload["candidates"], *payload["inventory"]]
        deleted = {row["relative_path"].partition("-")[2]: row for row in rows if row["is_deleted"]}
        self.assertEqual({row["is_deleted"] for row in rows}, {True, False})
        # WHY: the copies of deleted NTFS files are beside the listed folder; those that were in it, or may have been, belong to it.
        self.assertLessEqual({"견적서.txt", "안쪽.txt", "고아.txt", "밖.txt", "stale-entry.tmp"}, set(deleted))
        self.assertTrue(Path(deleted["견적서.txt"]["path"]).is_file())
        self.assertNotIn("서버 기록.txt", deleted)


STAMP = "2024-10-07 22:23:30 (UTC)"


def listed(meta: str, name: str, size: int) -> bytes:
    return "\t".join([f"{meta}:", name, STAMP, STAMP, STAMP, STAMP, str(size), "0", "0"]).encode() + b"\n"


class SleuthKitDeletedFileTests(unittest.TestCase):
    """``tsk_recover -e`` writes deleted files to their old paths, over each other and over existing ones."""

    def setUp(self) -> None:
        self.content = {
            "10": b"existing", "11": b"old and longer", "13": b"gone", "14": b"orphan", "15": b"taken over", "20": b"plain"
        }
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.stage = Path(temporary.name)
        self.root = self.stage / "fs"
        self.listing = b"".join(
            [
                listed("r/r 20-128-1", "docs/plain.txt", 5),
                listed("r/r 10-128-1", "docs/report.txt", 8),
                listed("-/r * 11-128-1", "docs/report.txt", 14),
                listed("r/- * 0", "docs/plain.txt", 0),
                listed("-/r * 13-128-1", "docs/gone.txt", 4),
                listed("-/r * 14-128-1", "$OrphanFiles/lost.txt", 6),
                listed("r/r * 15-128-1(realloc)", "docs/old name.txt", 10),
            ]
        )
        self.write("docs/plain.txt", b"plain")
        # WHY: tsk_recover 4.15 on Windows does not truncate the file it opens again: bytes 8 on are the deleted version's.
        self.write("docs/report.txt", b"existing" + b"longer")
        self.write("docs/gone.txt", b"gone")
        self.write("$OrphanFiles/lost.txt", b"orphan")
        self.write("docs/old name.txt", b"taken over")

    def write(self, name: str, body: bytes) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)

    def recover(self, *, unreadable: str = "") -> tuple[dict[str, object], dict[str, dict[str, object]]]:
        def runner(command: list[str], target: Path) -> subprocess.CompletedProcess[bytes]:
            address = command[-1].partition("-")[0]
            failed = address == unreadable
            body = self.listing if command[0] == "fls" else b"" if failed else self.content[address]
            Path(target).parent.mkdir(parents=True, exist_ok=True)
            Path(target).write_bytes(body)
            return subprocess.CompletedProcess(command, int(failed), b"", "")

        summary = run_extraction_gap_recovery(
            stage=self.stage, extract_dir=self.root, image="disk.raw", offset_sector=0, stream_runner=runner
        )
        payload = run_files_scan(self.root, inventory_all_files=True)
        return summary, {row["relative_path"]: row for row in (*payload["candidates"], *payload["inventory"])}

    def test_each_version_of_a_path_gets_its_own_file_and_state(self) -> None:
        summary, rows = self.recover()
        self.assertEqual(
            {name: (row["is_deleted"], (self.root / name).read_bytes()) for name, row in rows.items()},
            {
                "docs/plain.txt": (False, b"plain"),
                "docs/report.txt": (False, b"existing"),
                "_deleted_mft/11-report.txt": (True, b"old and longer"),
                "docs/gone.txt": (True, b"gone"),
                "$OrphanFiles/lost.txt": (True, b"orphan"),
                "docs/old name.txt": (True, b"taken over"),
            },
        )
        self.assertEqual(summary["deleted_files"]["separated_path_count"], 1)
        paths = {name: row["recovery"].get("original_relative_path") for name, row in rows.items() if row["is_deleted"]}
        self.assertEqual(paths["_deleted_mft/11-report.txt"], "docs/report.txt")
        self.assertEqual(paths["$OrphanFiles/lost.txt"], "(상위 폴더 기록 없음)/lost.txt")

    def test_a_record_in_use_again_gives_no_times_to_the_deleted_name(self) -> None:
        rows = self.recover()[1]
        self.assertEqual(rows["docs/gone.txt"]["fs_modified_at"], "2024-10-07T22:23:30+00:00")
        taken = rows["docs/old name.txt"]
        self.assertEqual((taken["fs_modified_at"], taken["recovery"]["content_state"]), (None, "reused"))
        self.assertIn("이 파일의 것이 아니고", taken["recovery"]["limitations"][0])

    def test_an_emptied_bin_is_not_a_live_one(self) -> None:
        """Sleuth Kit writes the deleted $I and $R files to their old place in the bin; only fls says that they are deleted."""
        user = "$Recycle.Bin/S-1-5-21-1-2-3-1001"
        index = b"".join(value.to_bytes(8, "little") for value in (1, 12, 130_717_015_020_000_000)) + "C:\\a.txt".encode("utf-16le").ljust(520, b"\x00")
        files = {"30": (f"{user}/$IAAAAAA.txt", index), "31": (f"{user}/$RAAAAAA.txt", b"twelve bytes"), "32": (f"{user}/$IBBBBBB.txt", index)}
        for inode, (name, body) in files.items():
            self.write(name, body)
            self.content[inode] = body
            self.listing += listed(f"{'r/r' if inode == '32' else '-/r *'} {inode}-128-1", name, len(body))
        self.recover()
        rows = {Path(row.path).name: row.details for row in collect_recycle_bin_artifacts(self.root)}
        states = {name: (row["index_file_state"], row["recovery"]["deletion_state"], row["recycle_body_status"]) for name, row in rows.items()}
        self.assertEqual(states, {"$IAAAAAA.txt": ("deleted", "unknown", "unconfirmed"), "$IBBBBBB.txt": ("live", "recycled", "missing")})
        self.assertIn("may have been restored", " ".join(rows["$IAAAAAA.txt"]["recovery"]["limitations"]))

    def test_a_mixed_file_that_cannot_be_separated_is_neither_existing_nor_deleted(self) -> None:
        summary, rows = self.recover(unreadable="10")
        self.assertIsNone(rows["docs/report.txt"]["is_deleted"])
        self.assertTrue(any("나누지 못한" in text for text in summary["warnings"]))

    def test_a_run_that_lists_one_folder_has_its_times_empty_and_deleted_files(self) -> None:
        self.listing = b"".join(
            [
                listed("r/r 20-128-1", "Users/kim/plain.txt", 5),
                listed("r/r 21-128-1", "Users/kim/empty.txt", 0),
                listed("r/r 22-128-1", "Windows/empty.log", 0),
                listed("r/r 10-128-1", "Users/kim/report.txt", 8),
                listed("-/r * 11-128-1", "Users/kim/report.txt", 14),
            ]
        )
        self.write("Users/kim/plain.txt", b"plain")
        self.write("Users/kim/report.txt", b"existing" + b"longer")
        self.recover()
        payload = run_files_scan(self.root / "Users", inventory_all_files=True)
        rows = {row["relative_path"]: row for row in (*payload["candidates"], *payload["inventory"])}
        self.assertEqual(
            {name: row["is_deleted"] for name, row in rows.items()},
            {"kim/plain.txt": False, "kim/empty.txt": False, "kim/report.txt": False, "_deleted_mft/11-report.txt": True},
        )
        self.assertEqual({row["fs_modified_at"] for row in rows.values()}, {"2024-10-07T22:23:30+00:00"})

    def test_a_deleted_file_is_never_matched_to_an_existing_one_by_size(self) -> None:
        self.listing += listed("r/r 30-128-1", "docs/unwritten.txt", 4)
        self.content["30"] = b"none"
        self.assertEqual(len(parse_fls_listing_bytes(self.listing)), 8)
        self.assertTrue(self.recover()[1]["docs/gone.txt"]["is_deleted"])
        lines = (self.stage / "extraction-inode-map.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertNotIn(30, [json.loads(line)["inode"] for line in lines])


if __name__ == "__main__":
    unittest.main()
