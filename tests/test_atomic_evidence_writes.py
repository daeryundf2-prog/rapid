"""Evidence records and run state files are replaced through ``core.atomic_files``, never written in place."""

from __future__ import annotations

import ast
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import artifact_export, atomic_files
from rapidtriage.core.run.progress import RunProgress
from rapidtriage.core.search_index import hashsets

PACKAGE = Path(atomic_files.__file__).resolve().parents[1]

# WHY: (module, function) pairs that write an evidence record or run state file; each must leave the writing to
# core.atomic_files (no in-place write_text/open("w"), no os.replace of its own temp file).
WRITERS = {
    "api/app/routes_runs.py": ["extract_run_rows"],
    "core/artifact_store.py": ["write_jsonl_artifact_manifest"],
    "core/artifact_export.py": ["write_artifact_export_manifest"],
    "core/bundle.py": ["build_submission_bundle"],
    "core/run/progress.py": ["_write_locked", "_write_plan_file_locked"],
    "core/extraction_failures.py": ["_write_json"],
    "core/run/plan.py": ["append_control_request"],
    "core/triage_rules/engine.py": ["_write_atomic"],
    "core/triage_rules/stage.py": ["_write_state"],
    "core/search_index/hashsets.py": ["create_hash_set"],
    "core/search_index/build.py": ["replace_index"],
    "core/carving.py": ["run_bounded_carving", "_write_checkpoint"],
    "core/e01_lazy.py": ["_write_stats"],
}


def _in_place_writes(function: ast.AST) -> list[str]:
    found = []
    for node in ast.walk(function):
        if not isinstance(node, ast.Call):
            continue
        callee = node.func
        name = callee.attr if isinstance(callee, ast.Attribute) else callee.id if isinstance(callee, ast.Name) else ""
        owner = callee.value.id if isinstance(callee, ast.Attribute) and isinstance(callee.value, ast.Name) else ""
        if name in {"write_text", "write_bytes"} or (owner == "os" and name in {"replace", "rename"}):
            found.append(f"{name}@{node.lineno}")
        elif name == "open" and any(
            isinstance(arg, ast.Constant) and isinstance(arg.value, str) and set(arg.value) & {"w", "a", "x"}
            for arg in [*node.args[1:2], *(keyword.value for keyword in node.keywords if keyword.arg == "mode")]
        ):
            found.append(f"open@{node.lineno}")
    return found


class EvidenceWritersUseAtomicFilesTests(unittest.TestCase):
    def test_no_evidence_writer_writes_in_place_or_renames_its_own_temp_file(self) -> None:
        offenders = {}
        for relative, names in WRITERS.items():
            tree = ast.parse((PACKAGE / relative).read_text(encoding="utf-8"))
            functions = {
                node.name: node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            for name in names:
                self.assertIn(name, functions, f"{relative} has no function {name}")
                writes = _in_place_writes(functions[name])
                if writes:
                    offenders[f"{relative}:{name}"] = writes
        self.assertEqual(offenders, {})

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
