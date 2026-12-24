"""Every file the package writes is replaced through ``core.atomic_files``, never written in place.

WHY (round-15 review): the guard listed a dozen known writer functions, so the artifact records JSONL,
the backup/columnar/NTFS manifests, the case catalog, job state and the E01/raw checkpoints kept
writing in place or renaming a fixed ``.tmp`` without fsync while the docs said every writer had moved.
The guard now scans every module of ``rapidtriage`` and allows only the exceptions named below.
"""

from __future__ import annotations

import ast
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import artifact_export, atomic_files
from rapidtriage.core.artifacts import write_artifact_records_jsonl
from rapidtriage.core.run.progress import RunProgress
from rapidtriage.core.search_index import hashsets

PACKAGE = Path(atomic_files.__file__).resolve().parents[1]
# WHY: the module that implements the atomic evidence-file replace is the one place its own open/replace calls belong.
IMPLEMENTATION = "core/atomic_files.py"

_APPEND = "append-only journal: each record is added at the end, earlier records are never rewritten"
_SCRATCH = "scratch file in a private temporary folder, deleted after use; never an output"
# WHY: the only writes that are not a whole-file evidence replace through core.atomic_files, each with why it is not one.
# Key: (module, qualified function); value: (the write kinds found there, the reason). A new write of any kind in
# any function, or a new kind in a listed one, fails the scan.
EXCEPTIONS: dict[tuple[str, str], tuple[frozenset[str], str]] = {
    ("api/app/analyses.py", "AnalysisContext.open_rows"): (frozenset({"open(ab)"}), _APPEND + " (analysis rows)"),
    ("api/app/analysis_kinds.py", "parse_mft_file"): (frozenset({"open(w)"}), "scratch spool mft-records.staging.jsonl, unlinked after it is streamed back"),
    ("api/app/analysis_kinds.py", "run_carve"): (frozenset({"open(w)"}), "scratch spool carve-sources.staging.jsonl, unlinked in finally"),
    ("api/app/report_download.py", "verified_case_report_response"): (frozenset({"open(wb)", "write_bytes"}), "download snapshot in a private 0700 temporary folder, removed after the response is sent"),
    ("artifacts/_shared.py", "HashedSnapshot._write_copy"): (frozenset({"open(wb)"}), _SCRATCH + " (handle returned open to the caller)"),
    ("artifacts/kakaotalk_messages.py", "decrypt_pages_to_file"): (frozenset({"open(wb)"}), "plaintext into the caller's 0600 mkstemp scratch file (deleted by remove_plaintext); a temp would lose the 0600 mode"),
    ("artifacts/mobile/adb_backup.py", "_InnerExtractor.open"): (frozenset({"open(xb)"}), "exclusive create: must refuse an existing file or link, never replace one"),
    ("artifacts/mobile/adb_backup.py", "_read_member"): (frozenset({"open(xb)"}), "exclusive create of a scratch member.db in a temporary folder"),
    ("core/artifacts.py", "stream_artifact_collection"): (frozenset({"open(w)", "write_text"}), "pass-1 scratch spool .raw.tmp, read twice and deleted; the records file itself goes through atomic_output"),
    ("core/audit.py", "keep_previous_version"): (frozenset({"os.replace"}), "rename-aside of the previous deliverable into its history folder (a move, not a write)"),
    ("core/benchmark.py", "build_synthetic_benchmark_case"): (frozenset({"write_text"}), "synthetic benchmark input of thousands of files; an fsync per file would distort the benchmark"),
    ("core/carving.py", "_append_progress"): (frozenset({"open(wb|ab)"}), _APPEND + " (carving progress; started with its generation line, fsynced per record)"),
    ("core/carving.py", "_audit_resume_refusal"): (frozenset({"open(a)"}), _APPEND + " (carving resume refusals)"),
    ("core/carving.py", "_stage_extracts"): (frozenset({"os.replace"}), "moves staged extracts, already fsynced by atomic_write_bytes and verified, into place as one batch with rollback"),
    ("core/case_json_store.py", "_quarantine"): (frozenset({"os.replace"}), "rename-aside of a refused pending record (a move, not a write)"),
    ("core/case_report.py", "write_case_report_docx"): (frozenset({"ZipFile(w)"}), "builds the .docx in memory (BytesIO), then atomic_write_bytes"),
    ("core/crash.py", "_write_private_text"): (frozenset({"fdopen(w)"}), "exclusive create of a new uniquely named crash report with mode 0600"),
    ("core/e01_lazy.py", "_launch"): (frozenset({"open(ab)"}), _APPEND + " (helper server log used as the child's stderr)"),
    ("core/e01_native.py", "_dump_ntfs_record"): (frozenset({"fdopen(wb)"}), "bulk E01 extraction: each file is created O_EXCL through the folder fd the name allocator pinned and unlinked on a write error; a killed process can leave a partial file"),
    ("core/extract_zip.py", "_write_verified_member"): (frozenset({"open(w)"}), "ZipFile.open(member, 'w'): a member inside the zip temp file, not a file on disk"),
    ("core/extract_zip.py", "verified_extract_zip"): (frozenset({"ZipFile(w)"}), "zip temp whose final name is its digest, published with publish_file once known"),
    ("core/extract.py", "copy_file_whole"): (frozenset({"Path.replace"}), "evidence copy through a .part name; a read-only mode copied from the source would refuse publish_file's reopen"),
    ("core/frametrace_import.py", "import_frametrace_package"): (frozenset({"write_text"}), _SCRATCH + " (importer inputs)"),
    ("core/jobs.py", "RunJobStore._load_state"): (frozenset({"Path.replace"}), "rename-aside of a damaged run list (a move, not a write)"),
    ("core/jobs.py", "RunJobStore._append_jsonl_locked"): (frozenset({"open(a+b)"}), _APPEND + " (job events; a torn line is ended before the next record)"),
    ("core/kakaotalk.py", "compile_userdir_bruteforce_helper"): (frozenset({"write_text"}), _SCRATCH + " (C source for the compiler)"),
    ("core/kakaotalk.py", "run_kakaotalk_userdir_bruteforce"): (frozenset({"write_text"}), _SCRATCH + " (candidate list for the helper)"),
    ("core/kakaotalk_algorithms.py", "decrypt_postpatch_v2_file"): (frozenset({"open(wb)"}), _SCRATCH + " (decrypted candidate for the SQLite gate)"),
    ("core/kakaotalk_algorithms.py", "validate_decrypted_sqlite_bytes"): (frozenset({"write_bytes"}), _SCRATCH + " (candidate image for the SQLite gate)"),
    ("core/ntfs_metadata.py", "run_stream_capped"): (frozenset({"open(r+b)"}), "cuts an injected two-argument runner's output to the cap before anything reads it"),
    ("core/run/feed_archive.py", "_Archiver.add"): (frozenset({"fdopen(wb)", "os.replace"}), "O_EXCL no-follow staging and replace relative to the pinned archive folder fd (openat), not by path"),
    ("core/run/persist.py", "DocumentTextSpool.__enter__"): (frozenset({"open(w)"}), "scratch spool deleted at run start and after the persist step"),
    ("core/search_index/hashsets.py", "_parse_csv"): (frozenset({"write_bytes"}), _SCRATCH + " (uploaded hash list for the feed parser)"),
    ("core/search_index/hashsets.py", "delete_hash_set"): (frozenset({"open(a)"}), _APPEND + " (hash-set deletions)"),
    ("core/telemetry/recorder.py", "_salt"): (frozenset({"open(xb)"}), "exclusive create: never overwrite an existing install salt"),
    ("core/telemetry/recorder.py", "record"): (frozenset({"open(a)"}), _APPEND + " (daily telemetry events)"),
}


def _modes(node: ast.expr | None) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.IfExp):
        return _modes(node.body) + _modes(node.orelse)
    return []


def _write_mode(call: ast.Call, name: str, is_method: bool) -> str | None:
    if name == "open":
        # WHY: Path.open(mode) and ZipFile.open(member, mode) take the mode first or second; open(file, mode) second (Python open specification).
        candidates = call.args[0:2] if is_method else call.args[1:2]
    elif name in {"fdopen", "ZipFile"}:
        candidates = call.args[1:2]
    else:
        return None
    modes = [mode for node in [*candidates, *(k.value for k in call.keywords if k.arg == "mode")] for mode in _modes(node)]
    writing = [mode for mode in modes if 0 < len(mode) <= 3 and set(mode) <= set("rwabxt+") and set(mode) & set("wax+")]
    return "|".join(writing) or None


def _call_name(call: ast.Call) -> tuple[str, str, bool]:
    callee = call.func
    if isinstance(callee, ast.Attribute):
        owner = callee.value.id if isinstance(callee.value, ast.Name) else ""
        return callee.attr, owner, True
    return (callee.id if isinstance(callee, ast.Name) else ""), "", False


def _calls_atomic_output(node: ast.AST) -> bool:
    return any(isinstance(sub, ast.Call) and _call_name(sub)[0] == "atomic_output" for sub in ast.walk(node))


def _atomic_temp_names(function: ast.AST) -> set[str]:
    """Names bound to an ``atomic_output`` temp (``with atomic_output(p) as t`` or ``t = stack.enter_context(atomic_output(p))``)."""
    names = set()
    for node in ast.walk(function):
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if isinstance(item.optional_vars, ast.Name) and _calls_atomic_output(item.context_expr):
                    names.add(item.optional_vars.id)
        elif isinstance(node, ast.Assign) and _calls_atomic_output(node.value):
            names.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return names


def _opens_atomic_temp(call: ast.Call, name: str, is_method: bool, temps: set[str]) -> bool:
    """Whether ``call`` opens a name bound to an ``atomic_output`` temp (``t.open(...)``, ``open(t)``, ``ZipFile(t)``)."""
    if name == "open" and is_method and isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
        return call.func.value.id in temps
    target = call.args[0] if call.args else None
    return isinstance(target, ast.Name) and target.id in temps


def _write_kind(call: ast.Call) -> str | None:
    name, owner, is_method = _call_name(call)
    if name in {"write_text", "write_bytes"}:
        return name
    if owner == "os" and name in {"replace", "rename"}:
        return f"os.{name}"
    if (
        is_method
        and name in {"replace", "rename"}
        and len(call.args) == 1
        and not call.keywords
        and not isinstance(call.args[0], ast.Constant)
    ):
        return f"Path.{name}"
    mode = _write_mode(call, name, is_method)
    return f"{name}({mode})" if mode else None


def package_writes() -> dict[tuple[str, str], set[str]]:
    """(module, qualified function) -> the write kinds in it that do not go through core.atomic_files."""
    found: dict[tuple[str, str], set[str]] = {}
    for path in sorted(PACKAGE.rglob("*.py")):
        relative = path.relative_to(PACKAGE).as_posix()
        if relative == IMPLEMENTATION:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))

        def visit(node: ast.AST, scope: str, temps: set[str], relative: str = relative) -> None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                scope = f"{scope}.{node.name}" if scope else node.name
                if not isinstance(node, ast.ClassDef):
                    temps = temps | _atomic_temp_names(node)
            if isinstance(node, ast.Call):
                kind = _write_kind(node)
                name, _owner, is_method = _call_name(node)
                if kind and not (name in {"open", "ZipFile"} and _opens_atomic_temp(node, name, is_method, temps)):
                    found.setdefault((relative, scope or "<module>"), set()).add(kind)
            for child in ast.iter_child_nodes(node):
                visit(child, scope, temps, relative)

        visit(tree, "", set())
    return found


class EvidenceWritersUseAtomicFilesTests(unittest.TestCase):
    def test_no_module_writes_in_place_or_renames_its_own_temp_file(self) -> None:
        found = package_writes()
        unexpected = {
            f"{module}:{function}": sorted(kinds - EXCEPTIONS.get((module, function), (frozenset(), ""))[0])
            for (module, function), kinds in found.items()
            if kinds - EXCEPTIONS.get((module, function), (frozenset(), ""))[0]
        }
        self.assertEqual(unexpected, {})
        # WHY: an exception whose evidence write is gone must leave the list, so the list stays the true set of exceptions.
        stale = sorted(f"{module}:{function}" for (module, function), (kinds, _reason) in EXCEPTIONS.items() if found.get((module, function)) != set(kinds))
        self.assertEqual(stale, [])

    def test_the_scan_sees_the_writes_it_is_meant_to_refuse(self) -> None:
        sample = ast.parse(
            "def f(p, q, fd):\n"
            "    p.write_text('x')\n    p.write_bytes(b'x')\n    open(p, 'w')\n    p.open('ab' if q else 'wb')\n"
            "    os.fdopen(fd, 'w')\n    os.replace(p, q)\n    p.replace(q)\n    zipfile.ZipFile(p, 'w')\n"
            "    with atomic_output(q) as t, t.open('w') as h:\n        pass\n"
            "    'a'.replace('a', 'b')\n    p.open('rb')\n"
        )
        kinds = sorted(kind for node in ast.walk(sample) if isinstance(node, ast.Call) if (kind := _write_kind(node)))
        self.assertEqual(
            kinds,
            sorted(["write_text", "write_bytes", "open(w)", "open(ab|wb)", "fdopen(w)", "os.replace", "Path.replace", "ZipFile(w)", "open(w)"]),
        )
        function = sample.body[0]
        temps = _atomic_temp_names(function)
        opened = [node for node in ast.walk(function) if isinstance(node, ast.Call) and _call_name(node)[0] == "open"]
        # WHY: only the open of the atomic_output temp (line 10) is allowed; the rest write evidence files in place or read.
        self.assertEqual([node.lineno for node in opened if _opens_atomic_temp(node, "open", _call_name(node)[2], temps)], [10])

    def test_replace_retry_budgets_are_defined_only_in_atomic_files(self) -> None:
        # WHY: four modules once kept their own REPLACE_ATTEMPTS (20, 3, 5, 40) for the same evidence replace; one source keeps them in step.
        own = sorted(
            f"{path.relative_to(PACKAGE).as_posix()}:{target.id}"
            for path in PACKAGE.rglob("*.py")
            if path.relative_to(PACKAGE).as_posix() != IMPLEMENTATION
            for node in ast.parse(path.read_text(encoding="utf-8")).body
            if isinstance(node, (ast.Assign, ast.AnnAssign))
            for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
            if isinstance(target, ast.Name) and "REPLACE_" in target.id and ("ATTEMPTS" in target.id or "RETRY" in target.id)
        )
        self.assertEqual(own, [])

    def test_artifact_records_that_fail_mid_stream_keep_the_previous_file_and_no_temp(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            records = Path(temp) / "artifacts.records.jsonl"
            write_artifact_records_jsonl([{"a": 1}, {"a": 2}], records)
            before = records.read_bytes()

            def rows():
                yield {"a": 3}
                raise OSError(28, "No space left on device")

            with self.assertRaises(OSError):
                write_artifact_records_jsonl(rows(), records)  # type: ignore[arg-type]
            self.assertEqual(records.read_bytes(), before)
            self.assertEqual([path.name for path in Path(temp).iterdir()], [records.name])
            self.assertEqual([json.loads(line) for line in before.splitlines()], [{"a": 1}, {"a": 2}])

    def test_a_manifest_whose_hashing_fails_keeps_the_previous_manifest_whole(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            first, second = folder / "a.xlsx", folder / "b.xlsx"
            first.write_bytes(b"a" * 10)
            second.write_bytes(b"b" * 20)
            manifest = folder / "생성된 전자정보.csv"
            artifact_export.write_artifact_export_manifest(manifest, [first])
            before = manifest.read_bytes()
            self.assertTrue(before.startswith("\ufeff파일명".encode()))
            real = artifact_export.compute_hashes_fresh

            def fail_on_second(path: Path) -> dict[str, str]:
                if path == second:
                    raise OSError(5, "Input/output error")
                return real(path)

            with mock.patch.object(artifact_export, "compute_hashes_fresh", fail_on_second), self.assertRaises(OSError):
                artifact_export.write_artifact_export_manifest(manifest, [first, second])
            # WHY: written in place, the evidence manifest was truncated to its header and first row.
            self.assertEqual(manifest.read_bytes(), before)
            self.assertEqual(sorted(path.name for path in folder.iterdir()), sorted([first.name, second.name, manifest.name]))
            artifact_export.write_artifact_export_manifest(manifest, [first, second])
            self.assertEqual(manifest.read_bytes().count(b"\r\n"), 3)

    def test_a_hash_set_that_fails_while_built_leaves_no_file_behind(self) -> None:
        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(os.environ, {hashsets.DATA_DIR_ENV: temp}):
            real_connect = hashsets.sqlite3.connect

            class FailingConnection:
                def __init__(self, path: str) -> None:
                    self._connection = real_connect(path)

                def execute(self, *args: object) -> object:
                    return self._connection.execute(*args)

                def executemany(self, *args: object) -> object:
                    raise hashsets.sqlite3.OperationalError("database or disk is full")

                def commit(self) -> None:
                    self._connection.commit()

                def close(self) -> None:
                    self._connection.close()

            with (
                mock.patch.object(hashsets.sqlite3, "connect", FailingConnection),
                self.assertRaises(hashsets.sqlite3.OperationalError),
            ):
                hashsets.create_hash_set(name="known", label="known-good", data=b"d41d8cd98f00b204e9800998ecf8427e\n")
            self.assertEqual([path.name for path in hashsets.hash_set_dir().iterdir()], [])
            created = hashsets.create_hash_set(name="known", label="known-good", data=b"d41d8cd98f00b204e9800998ecf8427e\n")
            self.assertEqual([path.name for path in hashsets.hash_set_dir().iterdir()], [f"{created['id']}.sqlite"])

    def test_a_progress_file_another_process_holds_keeps_its_last_state_and_no_temp_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            progress = RunProgress(output, heartbeat_interval=0)
            progress.start(stage="prepare")
            before = (output / "rapidtriage-run-progress.json").read_bytes()
            with (
                mock.patch.object(os, "replace", side_effect=PermissionError("held by a reader")),
                mock.patch.object(atomic_files.time, "sleep"),
            ):
                progress.provider_running("a")
            self.assertEqual((output / "rapidtriage-run-progress.json").read_bytes(), before)
            self.assertEqual([path.name for path in output.iterdir()], ["rapidtriage-run-progress.json"])
            self.assertEqual([error["error_type"] for error in progress.snapshot()["write_errors"]], ["PermissionError"])
            progress.finish(status="completed")


if __name__ == "__main__":
    unittest.main()
