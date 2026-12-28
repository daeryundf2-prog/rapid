from __future__ import annotations

import csv
import dataclasses
import errno
import hashlib
import json
import os
import tempfile
import unittest
from collections.abc import Iterable, Mapping
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows import filesystem as fs
from rapidtriage.core import artifacts, files


def _old_json_rows(path: Path) -> list[object]:
    text = path.read_text(encoding="utf-8")
    rows = [json.loads(line) for line in text.splitlines()] if path.suffix.lower() == ".jsonl" else json.loads(text)
    return [row for row in rows if isinstance(row, dict)]


def _old_import_records(root: Path) -> Iterable[object]:
    """Verbatim copy of the pre-change CSV/JSON import loop in WindowsFilesystemProvider.collect.

    The old build_filesystem_record computed ``file_hashes(path)`` per row; calling it without
    ``source_hashes`` reproduces exactly that path.
    """
    for path in fs.sorted_evidence_files(root):
        if path.suffix.lower() not in fs.SUPPORTED_SUFFIXES:
            continue
        family = fs.artifact_family(path)
        if not family:
            continue
        rows = fs.iter_csv_rows(path) if path.suffix.lower() == ".csv" else _old_json_rows(path)
        for index, row in enumerate(rows):
            if not isinstance(row, Mapping):
                continue
            yield fs.build_filesystem_record(path, family, row, index)


def _new_import_records(root: Path) -> list[object]:
    return [
        record
        for record in fs.WindowsFilesystemProvider().collect(root)
        if record.details.get("parser") == "windows-filesystem-import"
    ]


def _dump(records: Iterable[object]) -> str:
    return json.dumps([dataclasses.asdict(r) for r in records], sort_keys=True, default=str)


class FilesystemCsvHashParityTest(unittest.TestCase):
    def _build(self, root: Path) -> None:
        with (root / "MFTECmd_$MFT_Output.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["EntryNumber", "ParentEntryNumber", "FullPath", "InUse", "Created0x10"])
            for i in range(25):
                writer.writerow([i, 5, f"C:\\Users\\a\\f{i}.txt", "True" if i % 2 else "False", "2024-01-01T00:00:00Z"])
        (root / "sub").mkdir()
        (root / "sub" / "USNJrnl_out.JSONL").write_text(
            "\n".join(
                json.dumps({"UpdateSequenceNumber": i, "Name": f"x{i}", "Reason": "FileCreate", "UpdateTimestamp": "2024"})
                for i in range(10)
            ),
            encoding="utf-8",
        )
        (root / "mft_empty.csv").write_text("", encoding="utf-8")
        (root / "usn_list.json").write_text(json.dumps([1, "x", {"Name": "only"}]), encoding="utf-8")
        (root / "unrelated.csv").write_text("a,b\n1,2\n", encoding="utf-8")

    def test_parity_old_vs_new(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build(root)
            old = list(_old_import_records(root))
            new = _new_import_records(root)
            self.assertGreater(len(new), 30)
            self.assertEqual(_dump(old), _dump(new))
            self.assertIsNot(new[0].details["source_hashes"], new[1].details["source_hashes"])

    def test_tables_read_by_a_folder_name_are_named(self) -> None:
        table = "EntryNumber,FullPath\n42,Users/a.txt\n"
        cases = {
            "MFT 분석/evidence": {"docs/prices.csv": "Name,Amount\napple,3\n", "docs/a.json": '[{"x": 1}]', "docs/empty.csv": "", "mft.csv": table, "b.txt": "x"},
            "case/evidence": {"docs/prices.csv": "Name,Amount\napple,3\n", "Users/usn/out.csv": table, "usn.csv": table},
            "plain/evidence": {"docs/prices.csv": "Name,Amount\napple,3\n", "mft.csv": table},
        }
        expected = {"MFT 분석/evidence": (3, ["표 2개", "a.json, prices.csv"]), "case/evidence": (2, ["표 1개", "out.csv"]), "plain/evidence": (1, [])}
        with tempfile.TemporaryDirectory(prefix="plain") as tmp:
            for folder, tables in cases.items():
                root = Path(tmp) / folder
                for name, text in tables.items():
                    (root / name).parent.mkdir(parents=True, exist_ok=True)
                    (root / name).write_text(text, encoding="utf-8")
                provider = fs.WindowsFilesystemProvider()
                with self.subTest(folder):
                    rows = [row for row in provider.collect(root) if row.artifact_type in ("mft-record", "usn-record")]
                    notes = [note for note in provider.collection_notes if "폴더 이름에" in note]
                    self.assertEqual((len(rows), len(notes)), (expected[folder][0], bool(expected[folder][1])))
                    for part in expected[folder][1]:
                        self.assertIn(part, notes[0])

    def test_parity_symlinked_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            target = Path(outside) / "real.csv"
            target.write_text("EntryNumber,FullPath\n1,C:\\a\n2,C:\\b\n", encoding="utf-8")
            try:
                os.symlink(target, root / "MFT_link.csv")
            except OSError:
                self.skipTest("symlinks unsupported")
            self.assertEqual(_dump(_old_import_records(root)), _dump(_new_import_records(root)))

    def test_retries_hash_after_transient_read_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "MFT.csv"
            path.write_bytes(b"EntryNumber,FullPath\n1,one.txt\n2,two.txt\n3,three.txt\n")
            expected = {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            real_hashes = fs.file_hashes

            def fail_first_read(source: Path) -> dict[str, str]:
                if hash_file.call_count == 1:
                    with mock.patch.object(fs.collection_index, "open_content", side_effect=OSError("synthetic read failure")):
                        return real_hashes(source)
                return real_hashes(source)

            with mock.patch.object(fs.imports, "file_hashes", side_effect=fail_first_read) as hash_file:
                rows = _new_import_records(path.parent)
            self.assertEqual([row.details["source_hashes"] for row in rows], [{}, expected, expected])
            self.assertEqual(hash_file.call_count, 2)

    def test_append_invalidates_cached_source_hash(self) -> None:
        for indexed in (False, True):
            with self.subTest(indexed=indexed), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                path = root / "MFT.csv"
                path.write_bytes(b"EntryNumber,FullPath\n1,one.txt\n2,two.txt\n")
                if indexed:
                    index = fs.collection_index.CollectionIndex(root)
                    self.addCleanup(index.close)
                    index.build(
                        lambda _: False, scan_root=root, known_good_limit=-1,
                        media_hashes=False, files_enabled=True, scratch_dir=None,
                    )
                    fs.collection_index.publish(index)
                    self.addCleanup(fs.collection_index.remove, root)
                rows = (
                    row for row in fs.WindowsFilesystemProvider().collect(root)
                    if row.details.get("parser") == "windows-filesystem-import"
                )
                first = next(rows)
                initial = {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                self.assertEqual(first.details["source_hashes"], initial)
                with path.open("ab") as stream:
                    stream.write(b"3,three.txt\n")
                remaining = list(rows)
                self.assertEqual([row.details["source_index"] for row in remaining], [1, 2])
                expected = {} if indexed else {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                self.assertEqual([row.details["source_hashes"] for row in remaining], [expected, expected])

    def test_explicit_source_hashes_matches_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mft.csv"
            path.write_text("EntryNumber\n1\n", encoding="utf-8")
            row = {"EntryNumber": "1"}
            a = fs.build_filesystem_record(path, "mft", row, 0)
            b = fs.build_filesystem_record(path, "mft", row, 0, source_hashes=fs.file_hashes(path))
            self.assertEqual(_dump([a]), _dump([b]))

    def test_changed_exports_bind_remaining_rows_to_their_own_bytes(self) -> None:
        for suffix in ("csv", "json", "jsonl"):
            for change in ("replace", "rewrite"):
                with self.subTest(suffix=suffix, change=change), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    path = root / f"MFT.{suffix}"
                    versions = {}
                    for label in ("a", "b"):
                        data = [{"EntryNumber": i, "FullPath": f"{label}{i}"} for i in (1, 2)]
                        if suffix == "csv":
                            content = f"EntryNumber,FullPath\n1,{label}1\n2,{label}2\n"
                        elif suffix == "json":
                            content = json.dumps(data)
                        else:
                            content = "\n".join(json.dumps(row) for row in data)
                        versions[label] = content.encode("utf-8")
                    path.write_bytes(versions["a"])
                    rows = (row for row in fs.WindowsFilesystemProvider().collect(root)
                            if row.details.get("parser") == "windows-filesystem-import")
                    first = next(rows)
                    self.assertEqual(first.details["file_path"], "a1")
                    self.assertEqual(first.details["source_hashes"]["sha256"], hashlib.sha256(versions["a"]).hexdigest())
                    if change == "replace":
                        replacement = root / "replacement.tmp"
                        replacement.write_bytes(versions["b"])
                        replacement.replace(path)
                    else:
                        path.write_bytes(versions["b"])
                        timestamp = path.stat().st_mtime_ns + 2_000_000_000
                        os.utime(path, ns=(timestamp, timestamp))
                    remaining = list(rows)
                    self.assertEqual(len(remaining), 1)
                    second = remaining[0]
                    self.assertEqual(second.details["file_path"], "b2")
                    self.assertEqual(second.details["source_hashes"]["sha256"], hashlib.sha256(versions["b"]).hexdigest())

    def test_shorter_replacement_reports_unrecovered_rows(self) -> None:
        collect = fs.WindowsFilesystemProvider.collect
        for count in (0, 1, 2, 3):
            with self.subTest(count=count), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                path = root / "MFT.json"
                path.write_text(json.dumps([{"FullPath": f"a{i}"} for i in range(3)]), encoding="utf-8")
                replacement = root / "replacement.tmp"
                replacement.write_text(json.dumps([{"FullPath": f"b{i}"} for i in range(count)]), encoding="utf-8")

                def replace_after_first(provider, source, replacement=replacement, path=path):
                    rows = iter(collect(provider, source))
                    yield next(rows)
                    replacement.replace(path)
                    yield from rows

                with mock.patch.object(fs.WindowsFilesystemProvider, "collect", replace_after_first):
                    payload = artifacts.run_artifact_collection(root, kind="windows-filesystem", use_cache=False)
                records = payload["artifacts"]
                paths = [r["details"]["file_path"] for r in records if r["artifact_type"] == "mft-record"]
                self.assertEqual(paths, ["a0", *(f"b{i}" for i in range(1, count))])
                if count < 3:
                    self.assertEqual(payload["summary"]["collection_status"], "unreadable-partial")
                    errors = [r for r in records if r["artifact_type"] == "collection-error"]
                    self.assertEqual([(r["path"], r["details"]["reason"]) for r in errors],
                                     [(str(path.resolve()), "changed during collection")])
                    self.assertEqual(payload["summary"]["parser_error_count"], 1)
                else:
                    self.assertEqual(payload["summary"]["collection_status"], "completed")
                    self.assertEqual(payload["parser_errors"], [])

    def test_replacement_during_initial_hash_restarts_or_reports_change(self) -> None:
        replacement_bytes = b"EntryNumber,FullPath\n1,b\n"
        real_hashes = fs.file_hashes

        def collect(root: Path, *, keep_changing: bool):
            path = root / "MFT.csv"
            path.write_bytes(b"EntryNumber,FullPath\n1,a\n")

            def replace_then_hash(source):
                if keep_changing or hash_file.call_count == 1:
                    replacement = root / "replacement.tmp"
                    replacement.write_bytes(replacement_bytes)
                    replacement.replace(path)
                return real_hashes(source)

            with mock.patch.object(fs.imports, "file_hashes", side_effect=replace_then_hash) as hash_file:
                return list(fs.WindowsFilesystemProvider().collect(root))

        with tempfile.TemporaryDirectory() as tmp:
            rows = collect(Path(tmp), keep_changing=False)
            imported = [row for row in rows if row.details.get("parser") == "windows-filesystem-import"]
            self.assertEqual([row.details["file_path"] for row in imported], ["b"])
            self.assertEqual(imported[0].details["source_hashes"], {"sha256": hashlib.sha256(replacement_bytes).hexdigest()})
            changing = collect(Path(tmp), keep_changing=True)
            errors = [row for row in changing if row.artifact_type == "collection-error"]
            self.assertEqual([row.details["reason"] for row in errors], ["changed during collection"])
            self.assertFalse(any(row.details.get("parser") == "windows-filesystem-import" for row in changing))

    def test_run_index_flags_replacement_after_first_csv_row(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "MFT.csv"
            path.write_bytes(b"EntryNumber,FullPath\n1,a1\n2,a2\n")
            with mock.patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"}):
                files.enable_evidence_path_cache(root)
            try:
                rows = (row for row in fs.WindowsFilesystemProvider().collect(root)
                        if row.details.get("parser") == "windows-filesystem-import")
                self.assertEqual(next(rows).details["file_path"], "a1")
                replacement = root / "replacement.tmp"
                replacement.write_bytes(b"EntryNumber,FullPath\n1,b1\n2,b2\n")
                replacement.replace(path)
                remaining = list(rows)
                self.assertEqual(len(remaining), 1)
                self.assertEqual(remaining[0].details["source_hashes"], {})
                checked = artifacts.checked_artifact_row(remaining[0].to_dict(), indexed=True)
                self.assertEqual(checked["artifact_type"], "collection-error")
                self.assertEqual(checked["details"]["reason"], "changed during collection")
            finally:
                files.disable_evidence_path_cache(root)

    def test_hash_and_rows_share_bytes_even_if_a_rewrite_preserves_file_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "MFT.json"
            original = b'[{"EntryNumber":1,"FullPath":"a"}]'
            rewritten = original.replace(b'"a"', b'"b"')
            path.write_bytes(original)
            first_stat = path.stat()
            real_hashes = fs.file_hashes

            def rewrite_then_hash(source):
                path.write_bytes(rewritten)
                os.utime(path, ns=(first_stat.st_atime_ns, first_stat.st_mtime_ns))
                return real_hashes(source)

            # WHY: These rewrites share a size and timestamp, so the digest must distinguish them.
            file_version = fs._import_source_version

            def version(info):
                return file_version(info)[:4]

            with mock.patch.object(fs.imports, "_import_source_version", side_effect=version), mock.patch.object(
                fs.source_files, "_import_source_version", side_effect=version,
            ), mock.patch.object(
                fs.imports, "file_hashes", side_effect=rewrite_then_hash,
            ):
                rows = _new_import_records(root)
            self.assertEqual([row.details["file_path"] for row in rows], ["b"])
            self.assertEqual(rows[0].details["source_hashes"], {"sha256": hashlib.sha256(rewritten).hexdigest()})

    def test_stable_imports_from_memory_and_disk(self) -> None:
        for suffix in ("csv", "json", "jsonl"):
            for on_disk in (False, True):
                with self.subTest(suffix=suffix, on_disk=on_disk), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    path = root / f"MFT.{suffix}"
                    if suffix == "csv":
                        content = b"EntryNumber,FullPath\n1,sample\n"
                    elif suffix == "json":
                        content = b'[{"EntryNumber":1,"FullPath":"sample"}]'
                    else:
                        content = b'{"EntryNumber":1,"FullPath":"sample"}\n'
                    if on_disk:
                        # WHY: Padding forces a disk snapshot with the same single source record.
                        content += (b"\n" if suffix == "csv" else b" ") * fs.IMPORT_MEMORY_LIMIT
                    path.write_bytes(content)
                    records = _new_import_records(root)
                    self.assertEqual([r.details["file_path"] for r in records], ["sample"])
                    self.assertEqual(records[0].details["source_hashes"], {"sha256": hashlib.sha256(content).hexdigest()})

    def test_unavailable_scratch_marks_public_collection_partial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "MFT.json"
            data = [{"FullPath": "a", "padding": "x" * fs.IMPORT_MEMORY_LIMIT}, {"FullPath": "b"}, {"FullPath": "c"}]
            path.write_text(json.dumps(data), encoding="utf-8")
            with mock.patch.object(fs.collection_index.lookup, "scratch_directory", return_value=None):
                payload = artifacts.run_artifact_collection(root, kind="windows-filesystem", use_cache=False)
            self.assertEqual(payload["summary"]["collection_status"], "unreadable-partial")
            self.assertEqual([e["path"] for e in payload["parser_errors"]], [str(path.resolve())])
            self.assertEqual([(r["artifact_type"], r["details"]["errno"]) for r in payload["artifacts"]],
                             [("collection-error", errno.ENOSPC)])

    def test_spill_requires_scratch_outside_the_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "MFT.csv"
            header = b"EntryNumber,FullPath\n"
            with mock.patch.object(fs.collection_index.lookup, "scratch_directory", return_value=None), mock.patch.object(
                fs.tempfile, "TemporaryFile", side_effect=AssertionError("unexpected disk spill"),
            ):
                path.write_bytes(header + b"1,small\n")
                self.assertEqual(_new_import_records(root)[0].details["file_path"], "small")
                path.write_bytes(header + b"2,large\n" * (fs.IMPORT_MEMORY_LIMIT // 8 + 1))
                rows = list(fs.WindowsFilesystemProvider().collect(root))
            errors = [row for row in rows if row.artifact_type == "collection-error"]
            self.assertEqual([row.details["errno"] for row in errors], [errno.ENOSPC])


if __name__ == "__main__":
    unittest.main()
