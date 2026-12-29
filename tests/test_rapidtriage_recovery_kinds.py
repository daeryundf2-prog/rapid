from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.filesystem import (
    WindowsFilesystemProvider,
    build_native_mft_record,
    build_native_usn_record,
    collect_recycle_bin_artifacts,
)
from rapidtriage.core import collection_index
from rapidtriage.core.carving import run_bounded_carving
from rapidtriage.core.case_db import open_case_database
from rapidtriage.core.e01.contract import E01_STAGE_CHECKPOINT_NAME
from rapidtriage.core.extraction_failures.deleted_listing import (
    open_file_log,
    write_deleted_log,
)
from rapidtriage.core.extraction_failures.existing_listing import (
    EXISTING_FILE_LOG_VERSION,
    existing_log_path,
)
from rapidtriage.core.files import (
    disable_evidence_path_cache,
    enable_evidence_path_cache,
    evidence_paths,
    run_files_scan,
)
from rapidtriage.core.recovery import (
    CANDIDATE_KINDS,
    build_recovery_record,
    count_candidate_kinds,
    is_deleted_candidate_kind,
    is_recovered_candidate_kind,
    normalize_candidate_kind,
    recovery_record_from_payload,
)
from rapidtriage.core.timeline.artifact_events import extract_artifact_events
from rapidtriage.core.triage_rules.catalog import load_catalog

RECYCLE_BODY_LABELS = next(
    column["value_labels"]
    for family in load_catalog().families if family["id"] == "recycle"
    for column in family["core_columns"] if column["key"] == "recycle_body_status"
)


USER, OTHER_USER = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"


def index_file(original: str, size: int = 12) -> bytes:
    """A Windows 7 $I file: version, size, deletion time, and a path field of 260 characters."""
    header = b"".join(value.to_bytes(8, "little") for value in (1, size, 130_717_015_020_000_000))
    return header + original.encode("utf-16le").ljust(520, b"\x00")


def logged(name: str, *, folder: str = f"$Recycle.Bin/{USER}", content: str = "resident", **facts: object) -> dict[str, object]:
    """The row the image extraction logs for the deleted file ``_deleted_mft/<record>-<name>``."""
    record, _dash, leaf = name.partition("-")
    return {"output_path": f"_deleted_mft/{name}", "source_path": f"{folder}/{leaf}", "record": int(record), "written": True, "content": content, **facts}


class RecoveryModelUnitTests(unittest.TestCase):
    def test_taxonomy_matches_prd_vocabulary(self) -> None:
        self.assertEqual(
            set(CANDIDATE_KINDS),
            {"existing", "deleted-entry", "orphan-record", "carved", "partial-corrupt"},
        )

    def test_build_recovery_record_normalizes_fields(self) -> None:
        record = build_recovery_record(
            "deleted-or-free-key-cell",
            subtype="deleted-or-free-key-cell",
            confidence="MEDIUM",
            validation_status="partial",
            source_offset=4096,
            limitation="requires hbin context",
        )
        self.assertEqual(record["schema"], "candidate-kind-v1")
        self.assertEqual(record["candidate_kind"], "deleted-entry")
        self.assertEqual(record["subtype"], "deleted-or-free-key-cell")
        self.assertEqual(record["confidence"], "medium")
        self.assertEqual(record["validation_status"], "partial")
        self.assertEqual(record["source_offset"], 4096)
        self.assertEqual(record["limitations"], ["requires hbin context"])
        self.assertFalse(record["commercial_claim_allowed"])

    def test_build_recovery_record_defaults_for_unknown_values(self) -> None:
        record = build_recovery_record("not-a-real-kind", confidence="bogus", validation_status="bogus")
        self.assertEqual(record["candidate_kind"], "existing")
        self.assertEqual(record["confidence"], "unknown")
        self.assertEqual(record["validation_status"], "unverified")

    def test_kind_predicates(self) -> None:
        self.assertTrue(is_deleted_candidate_kind("deleted-entry"))
        self.assertTrue(is_deleted_candidate_kind("orphan-record"))
        self.assertTrue(is_deleted_candidate_kind("partial-corrupt"))
        self.assertFalse(is_deleted_candidate_kind("existing"))
        self.assertTrue(is_recovered_candidate_kind("carved"))
        self.assertTrue(is_recovered_candidate_kind("deleted-entry"))
        self.assertFalse(is_recovered_candidate_kind("existing"))

    def test_normalize_candidate_kind_aliases(self) -> None:
        self.assertEqual(normalize_candidate_kind("deleted-or-free-value-cell"), "deleted-entry")
        self.assertEqual(normalize_candidate_kind("recycle-bin-entry"), "deleted-entry")
        self.assertEqual(normalize_candidate_kind("truncated"), "partial-corrupt")
        self.assertEqual(normalize_candidate_kind(None), "existing")

    def test_recovery_record_from_payload_defaults_missing(self) -> None:
        self.assertEqual(recovery_record_from_payload({})["candidate_kind"], "existing")
        row = {"recovery": {"candidate_kind": "deleted-or-free-key-cell"}}
        self.assertEqual(recovery_record_from_payload(row)["candidate_kind"], "deleted-entry")

    def test_count_candidate_kinds(self) -> None:
        rows = [
            {"recovery": build_recovery_record("existing")},
            {"recovery": build_recovery_record("carved")},
            {"recovery": build_recovery_record("carved")},
            {},
        ]
        counts = count_candidate_kinds(rows)
        self.assertEqual(counts["existing"], 2)
        self.assertEqual(counts["carved"], 2)


class FilesScanRecoveryTests(unittest.TestCase):
    def test_files_candidates_carry_existing_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "report.txt").write_text("hello", encoding="utf-8")

            payload = run_files_scan(root, categories=["documents"])

            candidates = payload["candidates"]
            self.assertEqual(len(candidates), 1)
            recovery = candidates[0]["recovery"]
            self.assertEqual(recovery["schema"], "candidate-kind-v1")
            self.assertEqual(recovery["candidate_kind"], "existing")
            # r2: a folder (acquisition-copy) input does not say whether the original was allocated.
            self.assertEqual(recovery["deletion_state"], "unknown")
            self.assertEqual(recovery["confidence"], "high")
            self.assertEqual(recovery["source_path"], candidates[0]["path"])
            self.assertEqual(payload["summary"]["candidate_kind_counts"], {"existing": 1})

    def test_files_scan_does_not_mark_deleted_by_filename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "deleted-notes.txt").write_text("data", encoding="utf-8")

            payload = run_files_scan(root, categories=["documents"])

            recovery = payload["candidates"][0]["recovery"]
            self.assertEqual(recovery["candidate_kind"], "existing")
            # r2: a folder (acquisition-copy) input does not say whether the original was allocated.
            self.assertEqual(recovery["deletion_state"], "unknown")


class CarvingRecoveryTests(unittest.TestCase):
    def test_footer_validated_candidate_is_carved_high_confidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            root.mkdir()
            (root / "unallocated.bin").write_bytes(b"noise\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDRbodyIEND\xaeB`\x82tail")

            payload = run_bounded_carving(root, Path(tmp_dir) / "carve")

            entry = payload["entries"][0]
            recovery = entry["recovery"]
            self.assertEqual(recovery["candidate_kind"], "carved")
            self.assertEqual(recovery["confidence"], "high")
            self.assertEqual(recovery["validation_status"], "partial")
            self.assertEqual(recovery["boundary_method"], "signature-footer")
            self.assertEqual(recovery["signature_type"], "png")
            self.assertEqual(recovery["source_offset"], entry["offset"])
            self.assertEqual(payload["summary"]["candidate_kind_counts"], {"carved": 1})

    def test_missing_footer_is_partial_corrupt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            root.mkdir()
            (root / "slack.bin").write_bytes(b"\xff\xd8\xff\xe0truncated-image-without-eoi")

            payload = run_bounded_carving(root, Path(tmp_dir) / "carve")

            recovery = payload["entries"][0]["recovery"]
            self.assertEqual(recovery["candidate_kind"], "partial-corrupt")
            self.assertEqual(recovery["confidence"], "low")
            self.assertEqual(recovery["validation_status"], "partial")
            self.assertTrue(recovery["limitations"])

    def test_header_only_signature_is_low_confidence_carved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case"
            root.mkdir()
            (root / "frag.bin").write_bytes(b"PK\x03\x04\x14\x00\x00\x00\x08\x00zip-fragment")

            payload = run_bounded_carving(root, Path(tmp_dir) / "carve")

            recovery = payload["entries"][0]["recovery"]
            self.assertEqual(recovery["candidate_kind"], "carved")
            self.assertEqual(recovery["confidence"], "low")
            self.assertEqual(recovery["boundary_method"], "header-only-bounded")


class FilesystemRecoveryTests(unittest.TestCase):
    def test_reused_index_bytes_do_not_describe_the_deleted_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "fs"
            swept = root / "_deleted_mft"
            swept.mkdir(parents=True)
            names = ["10-$IAAAAAA.txt", "11-$IBBBBBB.txt"]
            for name in names:
                (swept / name).write_bytes(index_file(r"C:\Docs\readable.docx"))
            write_deleted_log(Path(tmp), "mft", [logged(names[0], content="reused"), logged(names[1])])
            rows = {Path(r.path).name: r.details for r in collect_recycle_bin_artifacts(root)}
        reused, resident = (rows[name] for name in names)
        self.assertEqual((resident["metadata_status"], resident["original_path"]), ("parsed", r"C:\Docs\readable.docx"))
        self.assertEqual((reused["original_path"], reused["deleted_at"], reused["deleted_at_filetime"]), ("", "", 0))
        self.assertEqual((reused["index_mft_record"], reused["recovery"]["confidence"]), (10, "unknown"))
        self.assertEqual(reused["source_hashes"], resident["source_hashes"])
        self.assertEqual(reused["observed_index_copy"]["original_path"], resident["original_path"])

    def test_deleted_index_needs_a_compatible_location_and_intact_storage(self) -> None:
        for folder, content, issue in (
            ("Users/Lab", "resident", "index-location-conflict"),
            (f"$Recycle.Bin/{USER}/$RARCHIV", "resident", "index-location-conflict"),
            (f"$Recycle.Bin/{USER}", "partly-reused", "index-storage-partly-reused"),
        ):
            with self.subTest(folder=folder, content=content), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "fs"
                swept = root / "_deleted_mft"
                swept.mkdir(parents=True)
                name, body = "10-$IAAAAAA", "11-$RAAAAAA"
                (swept / name).write_bytes(index_file(r"C:\other.docx", 4))
                (swept / body).write_bytes(b"data")
                logs = [logged(name, folder=folder, content=content, path_state="complete"), logged(body, path_state="complete")]
                if content == "resident":
                    # WHY: The original $I record identifies the recovered evidence even when a copy exists.
                    (swept / "12-$IAAAAAA").write_bytes(index_file(r"C:\own.docx", 4))
                    logs.append(logged("12-$IAAAAAA", path_state="complete"))
                write_deleted_log(Path(tmp), "mft", logs)
                rows = {Path(r.path).name: r.details for r in collect_recycle_bin_artifacts(root)}
                row = rows[name]
                self.assertEqual(row["metadata_issue"], issue)
                self.assertEqual(row["observed_index_copy"]["original_path"], r"C:\other.docx")
                self.assertEqual((row["original_path"], row["deleted_at"], row["recovery"]["confidence"]), ("", "", "unknown"))
                if content == "resident":
                    self.assertEqual(row["conflicting_index_path"], f"{folder}/$IAAAAAA")
                    self.assertFalse(row["paired_payload_path"])
                    self.assertEqual(rows["12-$IAAAAAA"]["paired_payload_path"], str((swept / body).resolve()))

    def _write_recycle_bin(self, root: Path, *, with_payload: bool) -> Path:
        recycle_dir = root / "$Recycle.Bin" / "S-1-5-21-test"
        recycle_dir.mkdir(parents=True)
        i_file = recycle_dir / "$IABCDEF.txt"
        name = "C:\\x\0".encode("utf-16le")
        blob = (
            (2).to_bytes(8, "little")
            + (100).to_bytes(8, "little")
            + (0).to_bytes(8, "little")
            + (len(name) // 2).to_bytes(4, "little")
            + name
        )
        i_file.write_bytes(blob)
        if with_payload:
            (recycle_dir / "$RABCDEF.txt").write_bytes(b"payload")
        return i_file

    def test_recycle_bin_entry_is_deleted_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            self._write_recycle_bin(root, with_payload=True)

            records = list(collect_recycle_bin_artifacts(root))

            self.assertEqual(len(records), 1)
            recovery = records[0].details["recovery"]
            self.assertEqual(recovery["candidate_kind"], "deleted-entry")
            self.assertEqual(recovery["deletion_state"], "recycled")
            self.assertEqual(recovery["confidence"], "high")
            self.assertEqual(recovery["source_record_id"], "ABCDEF.txt")

    def test_a_bin_folder_in_capitals_is_read_where_names_are_case_sensitive(self) -> None:
        """Windows names the bin of a removable or second volume "$RECYCLE.BIN"; the matcher of a Linux or macOS host is used here."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "evidence"
            self._write_recycle_bin(root / "volume", with_payload=True)
            (root / "volume" / "$Recycle.Bin").rename(root / "volume" / "bin")
            (root / "volume" / "bin").rename(root / "volume" / "$RECYCLE.BIN")
            enable_evidence_path_cache(root)
            try:
                with mock.patch.object(evidence_paths, "_EVIDENCE_PATH_CASE_SENSITIVE", True):
                    rows = [record.details for record in collect_recycle_bin_artifacts(root)]
            finally:
                disable_evidence_path_cache(root)
        [row] = rows
        self.assertEqual((row["sid_hint"], row["recycle_id"], row["paired_payload_kind"]), ("S-1-5-21-test", "ABCDEF.txt", "file"))
        self.assertIn("$RECYCLE.BIN", row["source_path"])

    def test_selected_bin_uses_only_its_own_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            volume = Path(temp) / "fs"
            selected = volume / "$RECYCLE.BIN"
            sid = selected / USER
            sid.mkdir(parents=True)
            for suffix in ("ABCDEF", "222222"):
                (sid / f"$I{suffix}").write_bytes(index_file(f"C:\\{suffix}", 1))
            (sid / "$RABCDEF").write_bytes(b"x")
            outside = volume / "_deleted_mft"
            outside.mkdir()
            (outside / "12-$R222222").write_bytes(b"y")
            rows = {r.details["recycle_id"]: r.details for r in collect_recycle_bin_artifacts(selected)}
            self.assertEqual(set(rows), {"ABCDEF", "222222"})
            for row in rows.values():
                self.assertEqual((row["index_file_state"], row["recovery"]["deletion_state"]), ("unknown", "unknown"))
            self.assertEqual((rows["ABCDEF"]["sid_hint"], rows["ABCDEF"]["paired_payload_path"]), (USER, str((sid / "$RABCDEF").resolve())))
            self.assertEqual(rows["222222"]["paired_payload_path"], "")

    def test_recycle_bin_without_payload_notes_limitation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            self._write_recycle_bin(root, with_payload=False)

            records = list(collect_recycle_bin_artifacts(root))

            recovery = records[0].details["recovery"]
            self.assertEqual(recovery["candidate_kind"], "deleted-entry")
            self.assertTrue(any("$R" in item for item in recovery["limitations"]))

    def test_index_files_of_an_emptied_bin_are_entries(self) -> None:
        """Emptying the bin deletes every $I; image extraction gives them back as "<record>-$IXXXXXX.ext"."""
        def index_file(original: str) -> bytes:
            """Windows 7: version 1, a fixed 260-character path field."""
            header = (1).to_bytes(8, "little") + (12).to_bytes(8, "little") + (130_717_015_020_000_000).to_bytes(8, "little")
            return header + original.encode("utf-16le").ljust(520, b"\x00")

        with tempfile.TemporaryDirectory() as tmp_dir:
            swept = Path(tmp_dir) / "_deleted_mft"
            swept.mkdir()
            (swept / "74757-$IKXD1U3.jpg").write_bytes(index_file("C:\\Users\\kim\\Burn\\flower.jpg"))
            (swept / "74700-$RKXD1U3.jpg").write_bytes(b"twelve bytes")
            (swept / "74311-$I55Z163").write_bytes(index_file("C:\\Users\\kim\\Burn\\pd"))
            (swept / "80000-$Info.txt").write_bytes(index_file("not an index file"))
            (swept / "copy-$IABCDEF.txt").write_bytes(index_file("unattributed copy"))
            rows = {str(row.details["original_path"]): row.details for row in collect_recycle_bin_artifacts(Path(tmp_dir))}

        self.assertEqual(set(rows), {"C:\\Users\\kim\\Burn\\flower.jpg", "C:\\Users\\kim\\Burn\\pd"})
        picture = rows["C:\\Users\\kim\\Burn\\flower.jpg"]
        self.assertEqual(picture["deleted_at"], "2015-03-24T20:11:42+00:00")
        self.assertEqual(picture["recycle_id"], "KXD1U3.jpg")
        self.assertEqual(picture["recycle_body_status"], "unconfirmed", "nothing in a bare folder says whether other files wrote there")
        self.assertEqual(picture["recovery"]["deletion_state"], "unknown", "a folder that is not a whole volume cannot rule out a restored file")
        self.assertEqual(rows["C:\\Users\\kim\\Burn\\pd"]["recycle_body_status"], "missing")

    def test_a_recovered_body_of_another_size_is_not_the_content(self) -> None:
        """Windows cuts a file to nothing before it deletes it: nine of ten $R files of the CFReDS 2015 PC image came back
        with 0 bytes and were called present, with the hash of an empty file."""
        original = "C:\\Users\\kim\\flower.jpg"
        index = (1).to_bytes(8, "little") + (12).to_bytes(8, "little") + (130_717_015_020_000_000).to_bytes(8, "little") + original.encode("utf-16le").ljust(520, b"\x00")
        for body, status in (
            (b"", "empty"), (b"longer than twelve", "size-mismatch"), (bytes(12), "zero-filled"), (b"twelve bytes", "present"),
        ):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as tmp_dir:
                swept = Path(tmp_dir) / "fs" / "_deleted_mft"
                swept.mkdir(parents=True)
                write_deleted_log(Path(tmp_dir), "mft", [logged("74700-$RKXD1U3.jpg")])
                (swept / "74757-$IKXD1U3.jpg").write_bytes(index)
                (swept / "74700-$RKXD1U3.jpg").write_bytes(body)
                [row] = [record.details for record in collect_recycle_bin_artifacts(swept.parent)]
                self.assertEqual(row["recycle_body_status"], status)
                self.assertEqual(bool(row["paired_payload_hashes"]), status != "empty")
                self.assertNotIn("본문 있음", RECYCLE_BODY_LABELS[status] if status != "present" else "")

    def test_a_recovered_body_whose_storage_another_file_uses_is_not_the_content(self) -> None:
        original = "C:\\Users\\kim\\flower.jpg"
        index = (1).to_bytes(8, "little") + (12).to_bytes(8, "little") + (130_717_015_020_000_000).to_bytes(8, "little") + original.encode("utf-16le").ljust(520, b"\x00")
        with tempfile.TemporaryDirectory() as tmp_dir:
            swept = Path(tmp_dir) / "fs" / "_deleted_mft"
            swept.mkdir(parents=True)
            (swept / "74757-$IKXD1U3.jpg").write_bytes(index)
            (swept / "74700-$RKXD1U3.jpg").write_bytes(b"other bytes!")
            write_deleted_log(Path(tmp_dir), "mft", [logged("74700-$RKXD1U3.jpg", content="reused")])
            [row] = [record.details for record in collect_recycle_bin_artifacts(swept.parent)]
            write_deleted_log(Path(tmp_dir), "mft", [logged("74700-$RKXD1U3.jpg", content="partly-reused", start_reused=False)])
            [partly] = [record.details for record in collect_recycle_bin_artifacts(swept.parent)]
            write_deleted_log(Path(tmp_dir), "mft", [logged("74700-$RKXD1U3.jpg", content="unknown")])
            [unsure] = [record.details for record in collect_recycle_bin_artifacts(swept.parent)]
        self.assertEqual((row["recycle_body_status"], row["paired_payload_hashes"]), ("reused", {}))
        self.assertIn("(원래 내용 아님)", RECYCLE_BODY_LABELS["reused"])
        for details, status, said in ((partly, "partly-reused", "일부"), (unsure, "unconfirmed", "확인하지 못")):
            self.assertEqual((details["recycle_body_status"], len(details["paired_payload_hashes"]["sha256"])), (status, 64))
            self.assertIn(said, details["paired_payload_hash_note_ko"])
            self.assertIn(said, RECYCLE_BODY_LABELS[status])

    def test_an_unreadable_index_does_not_make_an_empty_body_present(self) -> None:
        for body, status in ((b"", "empty"), (bytes(9), "zero-filled"), (b"something", "present")):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as tmp_dir:
                recycled = Path(tmp_dir) / "$Recycle.Bin" / "S-1-5-21-1-2-3-1001"
                recycled.mkdir(parents=True)
                (recycled / "$IKXD1U3.jpg").write_bytes(b"cut")
                (recycled / "$RKXD1U3.jpg").write_bytes(body)
                [refusal, row] = [record.details for record in collect_recycle_bin_artifacts(Path(tmp_dir))]
                self.assertEqual((row["metadata_status"], row["recycle_body_status"]), ("unreadable", status))
                self.assertTrue(refusal["parser_error"])

    def bin_rows(self, files: dict[str, bytes]) -> list[dict[str, object]]:
        with tempfile.TemporaryDirectory() as tmp_dir:
            for name, content in files.items():
                path = Path(tmp_dir, "$Recycle.Bin", USER, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            return [record.details for record in collect_recycle_bin_artifacts(Path(tmp_dir)) if record.artifact_type == "recycle-bin-entry"]

    def test_index_inside_a_recycled_folder_is_a_file_of_that_folder(self) -> None:
        files = {"$IFOLDER": index_file("C:\\archive", 0), "$RFOLDER/$IABCDEF.txt": index_file("C:\\old.docx")}
        [row] = self.bin_rows(files)
        self.assertEqual((row["original_path"], row["paired_payload_entry_count"]), ("C:\\archive", 1))

    def test_cut_index_keeps_the_fields_that_are_whole(self) -> None:
        whole = index_file("C:\\a.txt", 4096)
        for length, version, size in ((23, 1, 4096), (16, 1, 4096), (15, 1, None), (8, 1, None), (7, None, None), (0, None, None)):
            with self.subTest(length=length):
                [row] = self.bin_rows({"$IAAAAAA.txt": whole[:length]})
                self.assertEqual((row["metadata_status"], row["format_version"], row["deleted_file_size"]), ("unreadable", version, size))
        [row] = self.bin_rows({"$IAAAAAA.txt": (9).to_bytes(8, "little") + whole[8:]})
        self.assertEqual((row["format_version"], row["deleted_file_size"]), (None, None))
        [row] = self.bin_rows({"$IAAAAAA.txt": index_file("C:\\a.txt", 0)[:20]})
        self.assertEqual(row["deleted_file_size"], 0)

    def test_folder_that_cannot_be_listed_does_not_make_a_body_missing(self) -> None:
        files = {"$IAAAAAA.txt": index_file("C:\\a.txt"), "$RAAAAAA.txt": b"twelve bytes", "$IBBBBBB.txt": index_file("C:\\b.txt")}
        real = Path.iterdir

        def cut(path: Path):
            if path.name != USER:
                yield from real(path)
                return
            yield from sorted(item for item in real(path) if item.name.startswith("$RA"))
            raise OSError("directory damaged after these entries")

        with unittest.mock.patch.object(Path, "iterdir", cut):
            rows = {row["original_path"]: row["recycle_body_status"] for row in self.bin_rows(files)}
        self.assertEqual(rows, {"C:\\a.txt": "present", "C:\\b.txt": "unlisted"})
        self.assertEqual({row["recycle_body_status"] for row in self.bin_rows({"$IBBBBBB.txt": files["$IBBBBBB.txt"]})}, {"missing"})

    def test_an_item_put_back_from_the_bin_is_not_called_deleted(self) -> None:
        """Restoring deletes the $I file as emptying does; then the original path exists."""
        original = "C:\\Users\\kim\\flower.jpg"
        index = (1).to_bytes(8, "little") + (12).to_bytes(8, "little") + (130_717_015_020_000_000).to_bytes(8, "little") + original.encode("utf-16le").ljust(520, b"\x00")
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "fs"
            (root / "_deleted_mft").mkdir(parents=True)
            (root / "_deleted_mft" / "74757-$IKXD1U3.jpg").write_bytes(index)
            [unsure] = [record.details for record in collect_recycle_bin_artifacts(root)]
            manifest = {"recovered_root_manifest": {"native_extraction_stats": {"files": 1, "errors": 0}}}
            (Path(tmp_dir) / E01_STAGE_CHECKPOINT_NAME).write_text(json.dumps(manifest), encoding="utf-8")
            [emptied] = [record.details for record in collect_recycle_bin_artifacts(root)]
            (root / "Users" / "kim").mkdir(parents=True)
            (root / "Users" / "kim" / "flower.jpg").write_bytes(b"twelve bytes")
            [restored] = [record.details for record in collect_recycle_bin_artifacts(root)]
        self.assertEqual((unsure["original_path_in_evidence"], unsure["recovery"]["deletion_state"]), (None, "unknown"))
        self.assertTrue(unsure["presence_note_ko"])
        self.assertEqual((emptied["original_path_in_evidence"], emptied["recovery"]["deletion_state"]), (False, "deleted"))
        self.assertEqual((restored["original_path_in_evidence"], restored["recovery"]["deletion_state"]), (True, "unknown"))

    def test_a_recorded_path_that_leaves_the_volume_is_not_looked_up(self) -> None:
        """The evidence chooses the text of the original path; it must not make the scan ask for a file or a share outside the evidence."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case" / "fs"
            (root / "_deleted_mft").mkdir(parents=True)
            (root / "Users").mkdir()
            (root / "_").write_bytes(b"x")
            (Path(tmp_dir) / "outside.txt").write_bytes(b"x")
            manifest = {"recovered_root_manifest": {"native_extraction_stats": {"files": 1, "errors": 0}}}
            (root.parent / E01_STAGE_CHECKPOINT_NAME).write_text(json.dumps(manifest), encoding="utf-8")
            hostile = (
                "C:\\..\\..\\outside.txt", "C:\\Users\\..\\..\\..\\outside.txt", "C:\\..", "C:\\.. ", f"C:\\{tmp_dir}\\outside.txt",
                "C:\\C:/Windows/win.ini", "C:\\//host/share/x", "C:\\\\host\\share\\x", "\\\\host\\share\\x", "C:\\Users/", "C:\\",
            )
            for number, original in enumerate(hostile):
                index = (1).to_bytes(8, "little") + bytes(8) + (130_717_015_020_000_000).to_bytes(8, "little") + original.encode("utf-16le").ljust(520, b"\x00")
                (root / "_deleted_mft" / f"{number}-$IKXD1U3.jpg").write_bytes(index)
            real_exists = Path.exists

            def inside_only(path: Path, *args: object, **options: object) -> bool:
                # WHY: the folder walk of Python 3.11 asks for the evidence folders it lists.
                self.assertIn(path.name, (root.name, "_deleted_mft", "$Recycle.Bin"), "a path of the evidence was asked for")
                return real_exists(path, *args, **options)

            with mock.patch.object(Path, "exists", inside_only):
                rows = {record.details["original_path"]: record.details for record in collect_recycle_bin_artifacts(root)}
        self.assertEqual(set(rows), set(hostile))
        self.assertEqual({(row["original_path_in_evidence"], row["recovery"]["deletion_state"]) for row in rows.values()}, {(None, "unknown")})

    def test_a_body_that_cannot_be_read_keeps_its_row_and_the_rest_of_the_evidence(self) -> None:
        """A $R file locked by another program raised out of the collector: no row of the volume was left."""
        real = collection_index.open_content

        def locked(path: Path):
            if path.name == "$RLOCKED.txt":
                raise PermissionError(13, "Permission denied", str(path))
            return real(path)

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            recycled = root / "$Recycle.Bin" / "S-1-5-21-1-2-3-1001"
            recycled.mkdir(parents=True)
            for name in ("LOCKED", "OPENED"):
                original = f"C:\\{name}.txt"
                header = (2).to_bytes(8, "little") + (12).to_bytes(8, "little") + (130_717_015_020_000_000).to_bytes(8, "little")
                (recycled / f"$I{name}.txt").write_bytes(header + (len(original) + 1).to_bytes(4, "little") + (original + "\0").encode("utf-16le"))
                (recycled / f"$R{name}.txt").write_bytes(b"twelve bytes")
            (root / "holiday.jpg").write_bytes(b"MZ\x90\x00" + bytes(60))
            provider = WindowsFilesystemProvider()
            with mock.patch.object(collection_index, "open_content", locked):
                rows = [record.details | {"type": record.artifact_type} for record in provider.collect(root)]
        entries = {row["original_path"]: row for row in rows if row["type"] == "recycle-bin-entry"}
        self.assertEqual({path: row["recycle_body_status"] for path, row in entries.items()}, {"C:\\LOCKED.txt": "unreadable", "C:\\OPENED.txt": "present"})
        self.assertEqual((entries["C:\\LOCKED.txt"]["paired_payload_hashes"], bool(entries["C:\\LOCKED.txt"]["paired_payload_path"])), ({}, True))
        self.assertIn("file-signature-mismatch", {row["type"] for row in rows})
        self.assertTrue(any("$R 파일 1개는 읽지 못해" in note for note in provider.collection_notes), provider.collection_notes)

    def test_a_deleted_index_file_that_the_folder_still_lists_is_one_entry(self) -> None:
        """The extraction writes such a file twice: in the folder that lists it and among the deleted files."""
        index = (1).to_bytes(8, "little") + (12).to_bytes(8, "little") + (130_717_015_020_000_000).to_bytes(8, "little") + "C:\\a.jpg".encode("utf-16le").ljust(520, b"\x00")
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "fs"
            user = root / "$Recycle.Bin" / "S-1-5-21-1-2-3-1001"
            user.mkdir(parents=True)
            swept = root / "_deleted_mft"
            swept.mkdir()
            for path in (user / "$IKXD1U3.jpg", swept / "757-$IKXD1U3.jpg", swept / "758-$IAAAAAA.jpg"):
                path.write_bytes(index)
            (swept / "700-$RKXD1U3.jpg").write_bytes(b"twelve bytes")
            write_deleted_log(Path(tmp_dir), "mft", [
                logged("757-$IKXD1U3.jpg"),
                logged("758-$IAAAAAA.jpg", folder="(상위 폴더 12번 기록 없음)"),
                logged("700-$RKXD1U3.jpg", content="free"),
                {**logged("757-$IKXD1U3.jpg"), "output_path": "$Recycle.Bin/S-1-5-21-1-2-3-1001/$IKXD1U3.jpg", "still_indexed": True},
            ])
            rows = {row["recycle_id"]: row for row in (record.details for record in collect_recycle_bin_artifacts(root))}
            count = len(list(collect_recycle_bin_artifacts(root)))
        self.assertEqual((count, set(rows)), (2, {"KXD1U3.jpg", "AAAAAA.jpg"}))
        both = rows["KXD1U3.jpg"]
        self.assertEqual((both["sid_hint"], both["index_file_state"], both["recycle_body_status"]), ("S-1-5-21-1-2-3-1001", "deleted", "present"))
        self.assertEqual((rows["AAAAAA.jpg"]["sid_hint"], rows["AAAAAA.jpg"]["index_file_state"]), ("", "deleted"))

    def emptied(self, files: dict[str, bytes], rows: list[dict[str, object]], *, prepare=None) -> dict[str, dict]:
        """Rows by the name of their $I file of an extracted image whose deleted-file folder holds ``files``."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "fs"
            (root / "_deleted_mft").mkdir(parents=True)
            for name, body in files.items():
                (root / "_deleted_mft" / name).write_bytes(body)
            write_deleted_log(Path(tmp_dir), "mft", rows)
            manifest = {"recovered_root_manifest": {"native_extraction_stats": {"files": 1, "errors": 0}}}
            (Path(tmp_dir) / E01_STAGE_CHECKPOINT_NAME).write_text(json.dumps(manifest), encoding="utf-8")
            if prepare is not None:
                prepare(root)
            records = list(collect_recycle_bin_artifacts(root))
            payload = {"kind": "windows-filesystem", "artifacts": [record.to_dict() for record in records]}
            said = {event["path"]: event["summary"] for event in extract_artifact_events(payload, Path("a.json"))}
        return {Path(record.path).name: {**record.details, "said": said[record.path]} for record in records}

    def test_an_emptied_folder_is_named_by_its_recovered_files(self) -> None:
        folder = f"$Recycle.Bin/{USER}/$RAAAAAA"
        files = {"10-$IAAAAAA": index_file("C:\\plans", 0), "12-plan.docx": b"plan", "13-cost.xlsx": b"cost", "14-other.txt": b"x"}
        rows = [
            logged("10-$IAAAAAA"), logged("12-plan.docx", folder=folder), logged("13-cost.xlsx", folder=f"{folder}/2024"),
            logged("14-other.txt", folder=f"$Recycle.Bin/{USER}/$RBBBBBB"), {**logged("15-lost.txt", folder=folder), "written": False},
        ]
        row = self.emptied(files, rows)["10-$IAAAAAA"]
        self.assertEqual((row["recycle_body_status"], row["recovered_folder_file_count"]), ("folder-files", 2))
        self.assertEqual([Path(path).name for path in row["recovered_folder_files"]], ["12-plan.docx", "13-cost.xlsx"])
        self.assertIn("파일 2개를 복구함", row["said"])
        self.assertNotIn("본문 없음", row["said"])

    def test_an_emptied_folder_reads_the_same_in_both_extraction_layouts(self) -> None:
        """Sleuth Kit writes deleted files to their old path, so the $R folder is there again with nothing that exists in it."""
        inside = f"$Recycle.Bin/{USER}/$RAAAAAA"
        states = {"a.txt": "reused", "b.txt": "partly-reused", "c.txt": "unknown", "d.txt": "free"}
        index = f"$Recycle.Bin/{USER}/$IAAAAAA"

        def in_place(root: Path) -> None:
            (root / inside).mkdir(parents=True)
            (root / index).write_bytes(index_file("C:\\plans", 0))
            for name in states:
                (root / inside / name).write_bytes(b"plan")

        swept = {"10-$IAAAAAA": index_file("C:\\plans", 0), **{f"{20 + n}-{name}": b"plan" for n, name in enumerate(states)}}
        native = [logged("10-$IAAAAAA"), *(logged(f"{20 + n}-{name}", folder=inside, content=content) for n, (name, content) in enumerate(states.items()))]
        sleuth_kit = [{**row, "output_path": row["source_path"]} for row in native]
        rows = [
            self.emptied(swept, native)["10-$IAAAAAA"],
            self.emptied({}, sleuth_kit, prepare=in_place)["$IAAAAAA"],
            self.emptied(swept, [*native, *({**row, "still_indexed": True} for row in sleuth_kit)], prepare=in_place)["$IAAAAAA"],
        ]
        for row in rows:
            self.assertEqual((row["recycle_body_status"], row["recovered_folder_file_count"], row["paired_payload_path"]), ("folder-files", 4, ""))
            self.assertIn("파일 4개를 복구함", row["said"])
            self.assertNotIn("본문 있음", row["said"])
            for said in ("(원래 내용 아님) 1개", "일부를 다른 파일이 쓰는 것 1개", "확인하지 못한 것 1개"):
                self.assertIn(said, row["said"])

        def with_a_live_file(root: Path) -> None:
            in_place(root)
            (root / inside / "kept.txt").write_bytes(b"kept")

        self.assertEqual(self.emptied({}, sleuth_kit, prepare=with_a_live_file)["$IAAAAAA"]["recycle_body_status"], "present")

    def test_recovered_member_is_not_also_an_unrelated_body(self) -> None:
        files = {"10-$IFOLDER": index_file(r"C:\folder", 0), "11-$IAAAAAA.txt": index_file(r"C:\a.txt", 4), "12-$RAAAAAA.txt": b"data"}
        for state, parent in (("complete", f"$Recycle.Bin/{USER}"), ("parent-gone", "(missing)")):
            with self.subTest(state=state):
                rows = [logged("10-$IFOLDER"), logged("11-$IAAAAAA.txt"), logged("12-$RAAAAAA.txt", folder=f"{parent}/$RFOLDER", path_state=state)]
                entries = self.emptied(files, rows)
                self.assertEqual(entries["10-$IFOLDER"]["recovered_folder_file_count"], 1)
                self.assertEqual(entries["11-$IAAAAAA.txt"]["recycle_body_status"], "missing")
                self.assertFalse(entries["11-$IAAAAAA.txt"]["paired_payload_hashes"])

    def test_same_suffix_on_ten_independent_deletions(self) -> None:
        files, rows = {}, []
        for n in range(10):
            sid = f"$Recycle.Bin/S-1-5-21-1-2-3-{1000 + n}"
            index, body = f"{100+n}-$IAAAAAA.txt", f"{200+n}-$RAAAAAA.txt"
            files[index] = index_file(fr"C:\{n}.txt", 1)
            files[body] = bytes([n])
            rows.extend(logged(name, folder=sid, path_state="complete") for name in (index, body))
        entries = self.emptied(files, rows)
        for n in range(10):
            self.assertEqual(Path(entries[f"{100+n}-$IAAAAAA.txt"]["paired_payload_path"]).name, f"{200+n}-$RAAAAAA.txt")

    def test_swept_body_needs_a_compatible_original_location(self) -> None:
        body = "12-$RAAAAAA.txt"
        for folder, state, expected in (
            (f"$Recycle.Bin/{USER}", "complete", "present"),
            (f"$RECYCLE.BIN/{USER}", "complete", "present"),
            (f"$Recycle.Bin/{OTHER_USER}", "complete", "missing"),
            ("(상위 폴더 12번 기록 없음)", "parent-gone", "present"),
            (f"$Recycle.Bin/{USER}", "", "present"),
            ("Users/Public/lab", "complete", "missing"),
        ):
            with self.subTest(folder=folder, state=state):
                rows = [logged("10-$IAAAAAA.txt"), logged(body, folder=folder, path_state=state)]
                row = self.emptied({"10-$IAAAAAA.txt": index_file("C:\\a.txt", 4), body: b"data"}, rows)["10-$IAAAAAA.txt"]
                self.assertEqual(row["recycle_body_status"], expected)
                self.assertEqual(bool(row["paired_payload_hashes"]), expected == "present")

    def test_a_live_index_file_names_its_deleted_and_recovered_body(self) -> None:
        def live(root: Path) -> None:
            (root / "$Recycle.Bin" / USER).mkdir(parents=True)
            (root / "$Recycle.Bin" / USER / "$IAAAAAA.txt").write_bytes(index_file("C:\\a.txt"))

        for content, status in (("free", "present"), ("reused", "reused"), ("unknown", "unconfirmed")):
            with self.subTest(content=content):
                rows = [logged("12-$RAAAAAA.txt", content=content)]
                row = self.emptied({"12-$RAAAAAA.txt": b"twelve bytes"}, rows, prepare=live)["$IAAAAAA.txt"]
                self.assertEqual((row["index_file_state"], row["recycle_body_status"]), ("live", status))
                self.assertEqual(Path(row["paired_payload_path"]).name, "12-$RAAAAAA.txt")
                self.assertIn("12-$RAAAAAA.txt. $R 파일도 지워졌던 것을 복구함", row["said"])
                self.assertNotIn("no $R file", " ".join(row["recovery"]["limitations"]))
        other = [logged("12-$RAAAAAA.txt", folder=f"$Recycle.Bin/{OTHER_USER}", content="free")]
        self.assertEqual(self.emptied({"12-$RAAAAAA.txt": b"twelve bytes"}, other, prepare=live)["$IAAAAAA.txt"]["recycle_body_status"], "missing")

    def test_a_folder_that_only_recovered_files_made_is_not_at_its_original_place(self) -> None:
        def recovered_into(root: Path) -> None:
            (root / "plans" / "2024").mkdir(parents=True)
            (root / "plans" / "2024" / "a.txt").write_bytes(b"plan")

        def listed(*folders: str):
            def prepare(root: Path) -> None:
                recovered_into(root)
                with open_file_log(existing_log_path(root.parent), EXISTING_FILE_LOG_VERSION, "mft") as write:
                    for folder in folders:
                        write({"output_path": folder, "source_path": folder, "record": 30, "folder": True})
            return prepare

        def put_back(root: Path) -> None:
            recovered_into(root)
            (root / "plans" / "b.txt").write_bytes(b"kept")

        rows = [logged("10-$IAAAAAA"), {**logged("20-a.txt"), "output_path": "plans/2024/a.txt", "source_path": "plans/2024/a.txt", "still_indexed": True}]
        for prepare, state, deletion in (
            (listed("other"), False, "deleted"), (recovered_into, None, "unknown"), (listed("plans"), True, "unknown"), (put_back, True, "unknown"),
        ):
            with self.subTest(state=state):
                row = self.emptied({"10-$IAAAAAA": index_file("C:\\plans", 0)}, rows, prepare=prepare)["10-$IAAAAAA"]
                self.assertEqual((row["original_path_in_evidence"], row["recovery"]["deletion_state"]), (state, deletion))
                self.assertEqual("원래 위치에 폴더가 있음(되돌렸거나 다시 만든 폴더)" in row["said"], state is True)
                self.assertNotIn("원래 위치에 파일", row["said"])

    def test_an_item_with_a_file_at_its_original_path_is_not_called_lost(self) -> None:
        def put_back(root: Path) -> None:
            (root / "a.txt").write_bytes(b"twelve bytes")

        files, rows = {"10-$IAAAAAA.txt": index_file("C:\\a.txt")}, [logged("10-$IAAAAAA.txt")]
        there = self.emptied(files, rows, prepare=put_back)["10-$IAAAAAA.txt"]
        gone = self.emptied(files, rows)["10-$IAAAAAA.txt"]
        self.assertIn("원래 위치에 파일이 있음", there["said"])
        self.assertNotIn("원래 위치", gone["said"])
        for row in (there, gone):
            self.assertNotIn("복원 불가", row["said"])
            self.assertNotIn("not recoverable", " ".join(row["recovery"]["limitations"]))
        self.assertIn("restored and then moved, renamed or deleted", " ".join(gone["recovery"]["limitations"]))

    def test_a_deleted_copy_at_the_original_path_is_no_restored_item(self) -> None:
        def still_listed(root: Path) -> None:
            (root / "a.txt").write_bytes(b"twelve bytes")

        rows = [logged("10-$IAAAAAA.txt"), {**logged("20-a.txt", folder=""), "output_path": "a.txt", "source_path": "a.txt", "still_indexed": True}]
        row = self.emptied({"10-$IAAAAAA.txt": index_file("C:\\a.txt")}, rows, prepare=still_listed)["10-$IAAAAAA.txt"]
        self.assertEqual((row["original_path_in_evidence"], row["recovery"]["deletion_state"]), (False, "deleted"))
        self.assertIn("지워진 파일을 복구한 사본", row["presence_note_ko"])

    def test_the_folder_of_each_user_tells_two_files_of_one_name_apart(self) -> None:
        files = {
            "1-$IBBBBBB.txt": index_file("C:\\one.txt"), "2-$IBBBBBB.txt": index_file("C:\\two.txt"),
            "3-$RBBBBBB.txt": b"first  user.", "4-$RBBBBBB.txt": b"second user.",
        }
        first, second = f"$Recycle.Bin/{USER}", f"$Recycle.Bin/{OTHER_USER}"
        rows = [logged("1-$IBBBBBB.txt", folder=first), logged("2-$IBBBBBB.txt", folder=second), logged("3-$RBBBBBB.txt", folder=second), logged("4-$RBBBBBB.txt", folder=first)]
        found = self.emptied(files, rows)
        self.assertEqual(
            {name: (row["sid_hint"], row["recycle_body_status"], Path(row["paired_payload_path"]).name) for name, row in found.items()},
            {"1-$IBBBBBB.txt": (USER, "present", "4-$RBBBBBB.txt"), "2-$IBBBBBB.txt": (OTHER_USER, "present", "3-$RBBBBBB.txt")},
        )
        same_user = [logged(name, folder=first) for name in files]
        self.assertEqual({row["recycle_body_status"] for row in self.emptied(files, same_user).values()}, {"ambiguous"})

    def test_a_body_the_extraction_cut_is_an_incomplete_copy(self) -> None:
        for size in (0, 4):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as tmp_dir:
                recycled = Path(tmp_dir) / "fs" / "$Recycle.Bin" / USER
                recycled.mkdir(parents=True)
                (recycled / "$IAAAAAA.txt").write_bytes(index_file("C:\\a.txt"))
                (recycled / "$RAAAAAA.txt").write_bytes(b"twelve bytes"[:size])
                failure = {"relative_path": f"$Recycle.Bin/{USER}/$RAAAAAA.txt", "reason": "write-failed", "inode": 40, "size": size, "listing_size": 12}
                (Path(tmp_dir) / "extraction-failures.json").write_text(json.dumps({"failures": [failure]}), encoding="utf-8")
                (Path(tmp_dir) / "ads-map.json").write_text("{}", encoding="utf-8")
                [row] = [record.details for record in collect_recycle_bin_artifacts(recycled.parents[1])]
                self.assertEqual((row["recycle_body_status"], row["paired_payload_hashes"]), ("incomplete-copy", {}))
                self.assertIn("could not copy its $R file of 12 bytes in full", " ".join(row["recovery"]["limitations"]))
                self.assertNotIn("비어", RECYCLE_BODY_LABELS["incomplete-copy"])

    def test_live_indexes_compete_for_an_ownerless_swept_body(self) -> None:
        for owners, bodies, expected in (
            ((USER,), ("",), ("present",)),
            ((OTHER_USER,), ("",), ("present",)),
            ((USER,), (USER,), ("present",)),
            ((USER, OTHER_USER), (USER,), ("present", "missing")),
            ((USER, OTHER_USER), (USER, OTHER_USER), ("present", "present")),
            ((USER, OTHER_USER), ("",), ("ambiguous", "ambiguous")),
        ):
            with self.subTest(owners=owners, bodies=bodies), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / "fs"
                swept = root / "_deleted_mft"
                swept.mkdir(parents=True)
                for owner in owners:
                    folder = root / "$Recycle.Bin" / owner
                    folder.mkdir(parents=True)
                    (folder / "$IAAAAAA.txt").write_bytes(index_file("C:\\a.txt", 4))
                log = []
                for i, owner in enumerate(bodies):
                    name = f"{12+i}-$RAAAAAA.txt"
                    (swept / name).write_bytes(b"body")
                    log.append(logged(name, folder=f"$Recycle.Bin/{owner}" if owner else "(부모 없음)"))
                write_deleted_log(Path(tmp), "mft", log)
                rows = [r.details for r in collect_recycle_bin_artifacts(root)]
                self.assertEqual(tuple(r["recycle_body_status"] for r in rows), expected)
                if expected[0] == "ambiguous":
                    for row in rows:
                        self.assertFalse(row["paired_payload_hashes"])
                        self.assertEqual(row["paired_payload_candidates"], [str(swept / "12-$RAAAAAA.txt")])

    def test_recovered_files_of_one_name_are_not_paired_by_chance(self) -> None:
        index = (1).to_bytes(8, "little") + (12).to_bytes(8, "little") + (130_717_015_020_000_000).to_bytes(8, "little") + "C:\\a.jpg".encode("utf-16le").ljust(520, b"\x00")
        for names in (("1-$IKXD1U3.jpg", "2-$IKXD1U3.jpg", "3-$RKXD1U3.jpg"), ("1-$IKXD1U3.jpg", "3-$RKXD1U3.jpg", "4-$RKXD1U3.jpg")):
            with self.subTest(names=names), tempfile.TemporaryDirectory() as tmp_dir:
                swept = Path(tmp_dir) / "_deleted_mft"
                swept.mkdir()
                for name in names:
                    (swept / name).write_bytes(index if "$I" in name else b"twelve bytes")
                rows = [record.details for record in collect_recycle_bin_artifacts(Path(tmp_dir))]
                bodies = [name for name in names if "$R" in name]
                self.assertEqual(len(rows), 3 - len(bodies))
                for row in rows:
                    self.assertEqual((row["recycle_body_status"], row["paired_payload_path"], row["paired_payload_hashes"]), ("ambiguous", "", {}))
                    self.assertEqual([Path(path).name for path in row["paired_payload_candidates"]], bodies)
                    self.assertIn("more than one", " ".join(row["recovery"]["limitations"]))

    def test_mft_not_in_use_is_deleted_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            mft = Path(tmp_dir) / "$MFT"
            mft.write_bytes(b"\x00" * 64)
            record = {
                "record_number_candidate": 42,
                "record_offset": 43008,
                "in_use": False,
                "path_candidates": ["Users/a/deleted.txt"],
            }

            artifact = build_native_mft_record(mft, record, 0)

            recovery = artifact.details["recovery"]
            self.assertEqual(recovery["candidate_kind"], "deleted-entry")
            self.assertEqual(recovery["deletion_state"], "mft-record-not-in-use")
            self.assertEqual(recovery["source_record_id"], "42")
            self.assertEqual(recovery["source_offset"], 43008)

    def test_mft_in_use_without_path_is_orphan_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            mft = Path(tmp_dir) / "$MFT"
            mft.write_bytes(b"\x00" * 64)
            record = {"record_number_candidate": 7, "in_use": True, "path_candidates": []}

            artifact = build_native_mft_record(mft, record, 0)

            recovery = artifact.details["recovery"]
            self.assertEqual(recovery["candidate_kind"], "orphan-record")
            self.assertEqual(recovery["deletion_state"], "mft-parent-unresolved")

    def test_mft_in_use_with_path_is_existing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            mft = Path(tmp_dir) / "$MFT"
            mft.write_bytes(b"\x00" * 64)
            record = {
                "record_number_candidate": 5, "in_use": True, "path_candidates": ["Windows/a.txt"],
                "file_name_entries": [{"file_name": "a.txt"}],
            }

            artifact = build_native_mft_record(mft, record, 0)

            self.assertEqual(artifact.details["recovery"]["candidate_kind"], "existing")

    def test_usn_delete_event_is_deleted_entry_with_limitation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            journal = Path(tmp_dir) / "$UsnJrnl"
            journal.write_bytes(b"\x00" * 64)
            record = {
                "file_reference_number": 99,
                "record_offset": 512,
                "deleted_hint": True,
                "file_name": "gone.txt",
            }

            artifact = build_native_usn_record(journal, record, 0)

            recovery = artifact.details["recovery"]
            self.assertEqual(recovery["candidate_kind"], "deleted-entry")
            self.assertEqual(recovery["deletion_state"], "journal-observed-delete")
            self.assertTrue(any("not establish" in item for item in recovery["limitations"]))


class CaseDbRecoveryImportTests(unittest.TestCase):
    def _import_files_payload(self, tmp_dir: str, candidates: list[dict[str, object]]) -> dict[str, object] | None:
        root = Path(tmp_dir)
        files_path = root / "rapidtriage-files.json"
        files_path.write_text(json.dumps({"command": "files", "candidates": candidates}), encoding="utf-8")
        database = open_case_database(root / "case.db")
        database.import_run_output(
            {"outputs": {"files": str(files_path)}, "source": {"source_path": str(root)}},
            case_id="CASE-RECOVERY",
        )
        connection = sqlite3.connect(root / "case.db")
        try:
            connection.row_factory = sqlite3.Row
            row = connection.execute("SELECT * FROM file_record WHERE case_id = 'CASE-RECOVERY'").fetchone()
            return dict(row) if row is not None else None
        finally:
            connection.close()

    def test_import_marks_deleted_from_recovery_block_not_filename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            evidence = Path(tmp_dir) / "deleted-notes.txt"
            evidence.write_text("data", encoding="utf-8")
            row = self._import_files_payload(
                tmp_dir,
                [
                    {
                        "path": str(evidence),
                        "extension": ".txt",
                        "size": 4,
                        "modified_at": "2026-01-01T00:00:00",
                        "recovery": build_recovery_record("existing", deletion_state="allocated"),
                    }
                ],
            )
            self.assertIsNotNone(row)
            self.assertEqual(row["is_deleted"], 0)
            self.assertEqual(row["is_recovered"], 0)

    def test_import_records_carved_kind_and_source_offset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            evidence = Path(tmp_dir) / "carved.jpg"
            evidence.write_bytes(b"\xff\xd8\xff\xe0data\xff\xd9")
            row = self._import_files_payload(
                tmp_dir,
                [
                    {
                        "path": str(evidence),
                        "extension": ".jpg",
                        "size": 10,
                        "modified_at": "2026-01-01T00:00:00",
                        "recovery": build_recovery_record("carved", source_offset=8192),
                    }
                ],
            )
            self.assertIsNotNone(row)
            self.assertEqual(row["is_deleted"], 0)
            self.assertEqual(row["is_recovered"], 1)
            self.assertEqual(row["source_offset"], 8192)

    def test_import_legacy_row_without_recovery_defaults_existing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            evidence = Path(tmp_dir) / "file.txt"
            evidence.write_text("data", encoding="utf-8")
            row = self._import_files_payload(
                tmp_dir,
                [{"path": str(evidence), "extension": ".txt", "size": 4, "modified_at": "2026-01-01T00:00:00"}],
            )
            self.assertIsNotNone(row)
            self.assertEqual(row["is_deleted"], 0)


if __name__ == "__main__":
    unittest.main()
