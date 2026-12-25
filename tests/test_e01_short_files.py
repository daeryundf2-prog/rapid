"""A recovered file with fewer bytes than its $DATA attribute states is counted and disclosed, in both engines."""

from __future__ import annotations

import io
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import e01_native
from rapidtriage.core.deleted_storage import storage_reuse
from rapidtriage.core.e01.native_extraction import (
    native_coverage_notes,
    native_recovered_manifest,
)
from rapidtriage.core.e01_extract_engine import load_extract_extension
from rapidtriage.core.e01_native.ntfs_deleted import _ClusterUse
from rapidtriage.core.e01_native.ntfs_streams import NtfsMetadataStreams
from rapidtriage.core.extraction_failures import load_deleted_listing
from tests.ntfs_volume_gen import (
    BASE_TIME,
    CLUSTER,
    VolumeBuilder,
    apply_usa,
    encode_runs,
    nonresident_attr,
)

BODY = bytes(range(256)) * 16


@unittest.skipIf(e01_native.NTFS is None, "dissect.ntfs is not installed")
class ShortFileTests(unittest.TestCase):
    """NTFS: the attribute states the real size; an image cut at the end of its partition lacks the last clusters."""

    def image(self, directory: str) -> tuple[Path, int]:
        volume = VolumeBuilder()
        volume.alloc(300)
        volume.add_file(volume.root, "whole.txt", b"whole")
        volume.add_file(volume.root, "cut.bin", BODY * 8)
        data = bytearray(volume.build_volume())
        # WHY: a cut acquisition: the last run of the file reaches past the end of the evidence volume.
        clusters = len(BODY) * 8 // CLUSTER
        old = encode_runs([(data.index(BODY * 2) // CLUSTER, clusters)])
        end = len(data) // CLUSTER
        new = encode_runs([(end - 3, clusters)])
        position = data.index(old)
        self.assertEqual(len(old), len(new))
        data[position : position + len(old)] = new
        data[(end - 3) * CLUSTER :] = (BODY * 8)[: 3 * CLUSTER]
        path = Path(directory) / "volume.raw"
        path.write_bytes(bytes(data))
        return path, 3 * CLUSTER

    def test_short_copy_is_not_a_complete_recovery(self) -> None:
        engines = ["python"]
        module, _problem = load_extract_extension()
        if module is not None:
            engines.append("rust")
        for engine in engines:
            for threads in ("1", "4"):
                with (
                    self.subTest(engine=engine, threads=threads), tempfile.TemporaryDirectory() as temp,
                    patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": engine, "RAPIDTRIAGE_E01_EXTRACT_THREADS": threads}),
                    patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
                ):
                    image, available = self.image(temp)
                    result = e01_native.extract_e01_native(image, [image], Path(temp) / "fs", include_deleted=False)
                    self.assertEqual((Path(temp) / "fs" / "cut.bin").read_bytes(), (BODY * 8)[:available])
                    self.assertEqual(result["stats"]["short_files"], 1)
                    if engine == "rust":
                        self.assertEqual(result["extract_engine"]["active"], "rust")
        missing, reading = native_coverage_notes(result["stats"])
        self.assertEqual((len(missing), reading), (1, []))
        self.assertIn("파일 1개는 기록된 크기보다 짧게", missing[0])


@unittest.skipIf(e01_native.NTFS is None, "dissect.ntfs is not installed")
class ReusedClusterTests(unittest.TestCase):
    def test_deleted_file_whose_clusters_hold_another_file_is_named(self) -> None:
        """In the CFReDS 2015 "Data Leakage Case" 60 of 912 deleted files had clusters in use again; a deleted cloud
        database came back with the bytes of a Prefetch file."""
        volume = VolumeBuilder()
        for name, taken in (("reused.db", 3), ("partly.db", 1), ("free.db", 0)):
            volume.entries[volume.add_file(volume.root, name, name.encode() * 1000, deleted=True)].reused_clusters = taken
        with (
            tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": "python"}),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
        ):
            image = Path(temp) / "volume.raw"
            image.write_bytes(volume.build_volume())
            result = e01_native.extract_e01_native(image, [image], Path(temp) / "fs", system_dir=Path(temp) / "_system")
            manifest = native_recovered_manifest(Path(temp) / "fs", result, [])
            copies = {path.name.partition("-")[2]: storage_reuse(path) for path in (Path(temp) / "fs" / "_deleted_mft").iterdir()}
            listed = [json.loads(line) for line in load_deleted_listing(Path(temp) / "fs").rows.values()]
        self.assertEqual(copies, {"reused.db": "start", "partly.db": "start", "free.db": ""})
        self.assertEqual(
            [(row["source_path"], row["content"], row["content_clusters"], row["reused_clusters"], row["start_reused"]) for row in listed],
            [("reused.db", "reused", 3, 3, True), ("partly.db", "partly-reused", 3, 1, True), ("free.db", "free", 2, 0, False)],
        )
        counts = manifest["deleted_files"]["counts"]
        self.assertEqual((counts["content-reused"], counts["content-partly-reused"]), (1, 1))
        [note] = [note for note in manifest["extraction_notes_ko"] if "다른 파일이 쓴" in note]
        self.assertIn("전체를 나중에 다른 파일이 쓴 것이 1개, 일부를 쓴 것이 1개", note)

    def test_a_run_whose_later_clusters_were_taken_still_starts_with_its_own_bytes(self) -> None:
        volume = VolumeBuilder()
        volume.entries[volume.add_file(volume.root, "tail.db", b"tail.db" * 1000, deleted=True)].reused_clusters = 2
        data = bytearray(volume.build_volume())
        (bitmap, _length), *_rest = NtfsMetadataStreams(io.BytesIO(bytes(data))).open_stream(6).runs
        first = data.index(b"tail.db" * 100) // CLUSTER
        data[bitmap * CLUSTER + first // 8] &= ~(1 << first % 8)
        with (
            tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": "python"}),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
        ):
            image = Path(temp) / "volume.raw"
            image.write_bytes(bytes(data))
            e01_native.extract_e01_native(image, [image], Path(temp) / "fs", system_dir=Path(temp) / "_system")
            [copy] = (Path(temp) / "fs" / "_deleted_mft").iterdir()
            self.assertEqual(storage_reuse(copy), "part")

    def deleted_rows(self, volume: VolumeBuilder, *, log_at: int = 1000, log_tail: int = 0) -> dict[str, dict[str, object]]:
        """The logged deleted files by name, on a volume whose $Bitmap has every cluster free. Its log had its last checkpoint at ``log_at``
        and goes on to ``log_tail``."""
        data = bytearray(volume.build_volume())
        (bitmap, length), *_rest = NtfsMetadataStreams(io.BytesIO(bytes(data))).open_stream(6).runs
        (log, log_length), *_rest = NtfsMetadataStreams(io.BytesIO(bytes(data))).open_stream(2).runs
        restart, page = bytearray(4096), bytearray(4096)
        struct.pack_into("<4sHHQIIH", restart, 0, b"RSTR", 0x1E, 9, 0, 4096, 4096, 0x30)
        struct.pack_into("<Q8xI", restart, 0x30, log_at, 40)
        struct.pack_into("<4sHHQ16xQ", page, 0, b"RCRD", 0x28, 9, log_tail, log_tail)
        apply_usa(restart, 0x1E)
        data[log * CLUSTER : (log + log_length) * CLUSTER] = bytes(restart) + bytes(restart) + bytes(page) + b"\xff" * (log_length * CLUSTER - 3 * 4096)
        data[bitmap * CLUSTER : (bitmap + length) * CLUSTER] = bytes(length * CLUSTER)
        with (
            tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": "python"}),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
        ):
            image = Path(temp) / "volume.raw"
            image.write_bytes(bytes(data))
            e01_native.extract_e01_native(image, [image], Path(temp) / "fs", system_dir=Path(temp) / "_system")
            rows = [json.loads(line) for line in load_deleted_listing(Path(temp) / "fs").rows.values()]
        return {str(row["source_path"]): row for row in rows}

    def shared_clusters(self, files: dict[str, tuple[tuple[int, int, int] | None, int, int]], valid: dict[str, int] | None = None, **log: int) -> tuple[dict, dict, dict]:
        """``(taken, possible, record numbers)`` of deleted files of three clusters each, given as ``name: (minutes of the
        $STANDARD_INFORMATION and $FILE_NAME creation and of the last change, place in the order of deletions, first cluster)``."""
        volume = VolumeBuilder()
        volume.alloc(60)
        numbers = {name: volume.add_file(volume.root, name, name[:1].encode() * 9000, deleted=True) for name in files}
        record = volume._file_record

        def attributes(entry, name, data, layout, instance):  # type: ignore[no-untyped-def]
            raw = bytearray(nonresident_attr(0x80, [(files[entry.links[0].name][2], 3)], len(data), instance=instance))
            raw[0x38:0x40] = (valid or {}).get(entry.links[0].name, len(data)).to_bytes(8, "little")
            return [bytes(raw)]

        def file_record(entry):  # type: ignore[no-untyped-def]
            name = entry.links[0].name
            raw = bytearray(record(entry))
            if name in files:
                times, deleted, _place = files[name]
                raw[8:16] = deleted.to_bytes(8, "little")
                at = 0x38
                while (kind := int.from_bytes(raw[at : at + 4], "little")) in (0x10, 0x30):
                    value = at + int.from_bytes(raw[at + 0x14 : at + 0x16], "little") + (8 if kind == 0x30 else 0)
                    made = 0 if times is None else BASE_TIME + times[kind == 0x30] * 600_000_000
                    changed = 0 if times is None else max(made, BASE_TIME + times[2] * 600_000_000)
                    raw[value : value + 32] = struct.pack("<4Q", made, changed, changed, changed)
                    at += int.from_bytes(raw[at + 4 : at + 8], "little")
            return bytes(raw)

        with patch.object(volume, "_stream_attrs", attributes), patch.object(volume, "_file_record", file_record):
            rows = self.deleted_rows(volume, **log)
        return (*({name: row for name, row in rows.items() if row.get(key)} for key in ("reused_clusters", "possibly_reused_clusters")), numbers)

    def test_clusters_a_later_deleted_file_had_are_not_the_content(self) -> None:
        """The $Bitmap calls them free, yet they hold the later file, as in the NIST "Data Leakage Case"."""
        taken, possible, numbers = self.shared_clusters({"first.png": ((0, 0, 0), 10, 20), "second.pf": ((60, 60, 60), 20, 21), "alone.bin": ((0, 0, 0), 5, 40)})
        self.assertEqual((set(taken), possible), ({"first.png"}, {}))
        first = taken["first.png"]
        self.assertEqual((first["content"], first["content_clusters"], first["reused_clusters"], first["start_reused"]), ("partly-reused", 3, 2, False))
        self.assertEqual(first["later_deleted_records"], [numbers["second.pf"]])

    def test_an_order_that_the_traces_do_not_agree_on_is_not_stated(self) -> None:
        year, both = 525_600, {"a.jpg", "x.jpg"}
        for case, a, x, expected in (
            ("creation time of the older file set to the future", ((1, 1, 1), 20, 20), ((year, 0, 0), 10, 20), both),
            ("an old file moved to the place by defragmentation", ((0, 0, 0), 20, 20), ((60, 60, 60), 10, 20), both),
            ("no times on one record", ((1, 1, 1), 20, 20), (None, 10, 20), both),
            ("no order of deletions", ((0, 0, 0), 0, 20), ((60, 60, 60), 0, 20), both),
            ("one deletion for both", ((0, 0, 0), 7, 20), ((0, 0, 0), 7, 20), both),
            ("lifetimes that overlap", ((0, 0, 90), 20, 20), ((60, 60, 95), 10, 20), {"x.jpg"}),
        ):
            with self.subTest(case):
                taken, possible, _numbers = self.shared_clusters({"a.jpg": a, "x.jpg": x})
                self.assertEqual((taken, set(possible)), ({}, expected))
                self.assertTrue(all(row["start_possibly_reused"] and row["possibly_reused_clusters"] == 3 for row in possible.values()))

    def test_no_order_is_stated_on_a_volume_whose_log_was_reset(self) -> None:
        files = {"first.png": ((0, 0, 0), 10, 20), "second.pf": ((60, 60, 60), 20, 21)}
        both = {"first.png", "second.pf"}
        for case, log, taken, possible in (
            ("in order", {"log_at": 20}, {"first.png"}, set()),
            ("numbers above the log", {"log_at": 19}, set(), both),
            ("imaged in use: the log goes on behind its checkpoint", {"log_at": 15, "log_tail": 25}, {"first.png"}, set()),
            ("pages left from before the reset", {"log_at": 15, "log_tail": 1 << 40}, set(), both),
            ("no readable restart page", {"log_at": 0}, set(), both),
        ):
            with self.subTest(case):
                found = self.shared_clusters(files, **log)
                self.assertEqual((set(found[0]), set(found[1])), (taken, possible))

    def test_space_that_was_given_but_never_written_does_not_count(self) -> None:
        old, new = ((0, 0, 0), 10, 20), ((60, 60, 60), 20, 22)
        for name, valid in (("the later file wrote nothing", {"new.bin": 0}), ("the end of the old file was never written", {"old.jpg": 5000})):
            with self.subTest(name):
                self.assertEqual(self.shared_clusters({"old.jpg": old, "new.bin": new}, valid)[:2], ({}, {}))

    def test_a_compressed_deleted_file_is_checked_too(self) -> None:
        volume = VolumeBuilder()
        volume.add_file(volume.root, "packed.db", b"packed" * 8000, layout="compressed", deleted=True)
        with (
            tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": "python"}),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
        ):
            image = Path(temp) / "volume.raw"
            image.write_bytes(volume.build_volume())
            e01_native.extract_e01_native(image, [image], Path(temp) / "fs", system_dir=Path(temp) / "_system")
            [row] = [json.loads(line) for line in load_deleted_listing(Path(temp) / "fs").rows.values()]
        self.assertEqual((row["content"], row["start_reused"]), ("reused", True))

    def test_a_damaged_run_longer_than_the_volume_has_no_count(self) -> None:
        clusters = _ClusterUse(NtfsMetadataStreams(io.BytesIO(VolumeBuilder().build_volume())))
        self.assertEqual(clusters.used(4, 8), 8)
        self.assertEqual([clusters.used(4, 1 << 60), clusters.used(-3, 2), clusters.used(1 << 50, 9)], [None, None, None])


if __name__ == "__main__":
    unittest.main()
