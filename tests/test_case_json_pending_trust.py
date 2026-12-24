"""A case JSON's pending record is input from the case folder, not trusted state.

Settling it writes only that case JSON and its audit receipt, finds the DB by name next to them (so a
moved case folder settles the same way), refuses a record that is not this case's, and a reader neither
waits for a writer nor writes anything.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from rapidtriage.cli import case as cli_case
from rapidtriage.cli import main
from rapidtriage.core.audit import audit_path_for
from rapidtriage.core.case import load_case_payload, save_case_payload
from rapidtriage.core.case_json_store import (
    locked_case_json,
    pending_case_json_write_path,
)
from rapidtriage.core.file_lock import FileLockTimeout
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.test_case_json_durability import _files_payload

HAS_FASTAPI = True
try:
    from fastapi.testclient import TestClient  # noqa: F401
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

if HAS_FASTAPI:
    from tests.test_report_include_relevant import _CRASH

REPO = Path(__file__).resolve().parents[1]


def _case(title: str) -> dict[str, object]:
    return {"command": "case", "case_id": "case-1", "title": title, "bookmarks": []}


def _digest(body: dict[str, object]) -> str:
    """The record digest as the module docstring defines it (anyone can compute it: it is not a secret)."""
    return hashlib.sha256(
        json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _settle(case_path: Path) -> None:
    with locked_case_json(case_path):
        pass


def _rejected(case_path: Path) -> list[str]:
    return sorted(path.name for path in case_path.parent.glob(f"{case_path.name}.pending.rejected-*.json"))


class TamperedPendingRecordTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.case_dir = self.root / "run"
        self.case_dir.mkdir()
        self.case_path = self.case_dir / "rapidtriage-case.json"
        save_case_payload(self.case_path, _case("current"))
        self.case_before = self.case_path.read_bytes()
        self.outside = self.root / "outside.txt"
        self.outside.write_text("untouched", encoding="utf-8")

    def write_pending(self, record: dict[str, object]) -> None:
        pending_case_json_write_path(self.case_path).write_text(json.dumps(record), encoding="utf-8")

    def assert_nothing_written(self) -> None:
        self.assertEqual(self.outside.read_text(encoding="utf-8"), "untouched")
        self.assertEqual(self.case_path.read_bytes(), self.case_before)

    def test_a_record_naming_a_file_outside_the_case_folder_is_never_written_by_a_read_or_a_write(self) -> None:
        # WHY: the round-14 format named the paths to restore; a crafted run folder made a mere read overwrite any file.
        self.write_pending({
            "version": 1,
            "database": str(self.root / "missing.db"),
            "token": "0" * 32,
            "files": [{"path": str(self.outside), "text": "pwned"}, {"path": str(self.root / "new.txt"), "text": "x"}],
        })
        self.assertEqual(load_case_payload(self.case_path)["title"], "current")
        self.assert_nothing_written()
        self.assertTrue(pending_case_json_write_path(self.case_path).exists())
        _settle(self.case_path)
        self.assert_nothing_written()
        self.assertFalse((self.root / "new.txt").exists())
        self.assertFalse(pending_case_json_write_path(self.case_path).exists())
        self.assertEqual(len(_rejected(self.case_path)), 1)

    def test_a_record_with_a_valid_digest_still_writes_only_this_case_json_and_its_receipt(self) -> None:
        current = self.case_before.decode("utf-8")
        body = {
            "version": 2,
            "case_json": self.case_path.name,
            "database": "rapidtriage-case.db",
            "token": "1" * 32,
            "written_sha256": hashlib.sha256(current.encode("utf-8")).hexdigest(),
            "previous": {"case_json": json.dumps(_case("restored")), "audit": None},
            # WHY: extra keys naming paths are not part of the record format and are not read: what is put back is always derived from the case JSON's own path.
            "files": [{"path": str(self.outside), "text": "pwned"}],
            "path": str(self.outside),
        }
        self.write_pending({**body, "digest": _digest(body)})
        _settle(self.case_path)
        self.assertEqual(self.outside.read_text(encoding="utf-8"), "untouched")
        self.assertEqual(load_case_payload(self.case_path)["title"], "restored")
        self.assertEqual(sorted(path.name for path in self.root.iterdir()), ["outside.txt", "run"])

    def test_a_record_naming_a_db_outside_the_folder_or_a_case_json_it_did_not_write_is_set_aside(self) -> None:
        current = self.case_before.decode("utf-8")
        cases = {
            "db outside": {"database": "../outside.db", "written_sha256": hashlib.sha256(current.encode()).hexdigest()},
            "db absolute": {"database": str(self.root / "x.db"), "written_sha256": hashlib.sha256(current.encode()).hexdigest()},
            "other case json": {"database": "rapidtriage-case.db", "written_sha256": "a" * 64},
        }
        for label, fields in cases.items():
            with self.subTest(label):
                body = {
                    "version": 2,
                    "case_json": self.case_path.name,
                    "token": "2" * 32,
                    "previous": {"case_json": json.dumps(_case("forged")), "audit": "forged receipt"},
                    **fields,
                }
                self.write_pending({**body, "digest": _digest(body)})
                _settle(self.case_path)
                self.assert_nothing_written()
                self.assertFalse(audit_path_for(self.case_path).exists())
                self.assertFalse(pending_case_json_write_path(self.case_path).exists())
        self.assertEqual(len(_rejected(self.case_path)), 3)

    def test_a_record_whose_digest_does_not_match_is_set_aside(self) -> None:
        current = self.case_before.decode("utf-8")
        body = {
            "version": 2,
            "case_json": self.case_path.name,
            "database": "rapidtriage-case.db",
            "token": "3" * 32,
            "written_sha256": hashlib.sha256(current.encode("utf-8")).hexdigest(),
            "previous": {"case_json": json.dumps(_case("edited")), "audit": None},
        }
        self.write_pending({**body, "digest": _digest({**body, "previous": {"case_json": "{}", "audit": None}})})
        self.assertEqual(load_case_payload(self.case_path)["title"], "current")
        _settle(self.case_path)
        self.assert_nothing_written()
        self.assertEqual(len(_rejected(self.case_path)), 1)

    def test_a_pending_record_that_is_a_symbolic_link_is_set_aside_unread(self) -> None:
        target = self.root / "elsewhere.json"
        target.write_text("{}", encoding="utf-8")
        pending_case_json_write_path(self.case_path).symlink_to(target)
        _settle(self.case_path)
        self.assert_nothing_written()
        self.assertEqual(target.read_text(encoding="utf-8"), "{}")
        self.assertEqual(len(_rejected(self.case_path)), 1)

    def test_a_case_json_that_is_a_symbolic_link_is_never_written_through(self) -> None:
        outside_case = self.root / "outside-case.json"
        save_case_payload(outside_case, _case("another case outside this folder"))
        outside_before = outside_case.read_bytes()
        linked_dir = self.root / "linked"
        linked_dir.mkdir()
        case_path = linked_dir / "rapidtriage-case.json"
        case_path.symlink_to(outside_case)
        files_json = self.root / "files.json"
        files_json.write_text(json.dumps(_files_payload()), encoding="utf-8")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["case", str(case_path), "--source", str(files_json), "--pointer", "/candidates/0"])
        self.assertEqual(outside_case.read_bytes(), outside_before)
        self.assertTrue(case_path.is_symlink())
        self.assertFalse(audit_path_for(outside_case).exists())
        with self.assertRaises(OSError):
            save_case_payload(case_path, _case("through the link"))
        self.assertEqual(outside_case.read_bytes(), outside_before)


class CliAuditReceiptTests(unittest.TestCase):
    def test_the_cli_writes_the_audit_receipt_while_it_still_holds_the_case_json_lock(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            case_path = Path(temp) / "rapidtriage-case.json"
            save_case_payload(case_path, _case("first"))
            files_json = Path(temp) / "files.json"
            files_json.write_text(json.dumps(_files_payload()), encoding="utf-8")

            real = cli_case.write_audit_record
            outcome: list[str] = []

            def audit_while_another_writer_tries(*args: object, **kwargs: object) -> object:
                def other_writer() -> None:
                    try:
                        with locked_case_json(case_path, timeout=0.2):
                            outcome.append("other writer got the lock")
                    except FileLockTimeout:
                        outcome.append("other writer waited")

                thread = threading.Thread(target=other_writer)
                thread.start()
                thread.join(10)
                return real(*args, **kwargs)

            with mock.patch.object(cli_case, "write_audit_record", audit_while_another_writer_tries), redirect_stdout(io.StringIO()):
                exit_code = main(["case", str(case_path), "--source", str(files_json), "--pointer", "/candidates/0"])
            self.assertEqual(exit_code, 0)
            self.assertEqual(outcome, ["other writer waited"])
            self.assertTrue(audit_path_for(case_path).is_file())


_HOLD_LOCK = r"""
import sys, time
from pathlib import Path
from rapidtriage.core import case_json_store
case_path = Path(sys.argv[1])
# WHY: hold the lock as a slow writer would, without settling the pending record first.
with case_json_store.exclusive_file_lock(case_json_store.case_json_lock_path(case_path), timeout=10):
    print("locked", flush=True)
    time.sleep(float(sys.argv[2]))
"""


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class CrashedWriteFolderTests(unittest.TestCase):
    """A bulk include that died before / after its DB commit, then the run folder moved, copied or read."""

    crashed: dict[str, tuple[Path, dict[str, str]]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        cls.crashed = {}
        for when in ("before-commit", "after-commit"):
            out = Path(cls.temp.name).resolve() / when / "sample"
            process = subprocess.run(
                [sys.executable, "-c", _CRASH, str(out), when],
                cwd=REPO,
                env={**os.environ, "PYTHONPATH": str(REPO)},
                capture_output=True,
                text=True,
                timeout=600,
            )
            if process.returncode != 9:
                raise AssertionError(process.stderr[-2000:])
            cls.crashed[when] = (out, json.loads(process.stdout.splitlines()[0]))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def copy_of(self, when: str, name: str) -> tuple[Path, Path, dict[str, str]]:
        """A copy of the crashed run folder at a new place; the original is left as the crash left it."""
        source, state = self.crashed[when]
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        target = Path(temp.name) / name
        shutil.copytree(source, target, symlinks=True)
        case_path = target / Path(state["case_path"]).relative_to(source)
        return source, case_path, state

    @staticmethod
    def included(case_path: Path) -> bool:
        return bool(json.loads(case_path.read_text(encoding="utf-8"))["bookmarks"][0]["review"]["include_in_report"])

    def test_a_moved_folder_keeps_a_write_its_db_committed(self) -> None:
        # WHY: the round-14 record named the DB by absolute path; after a move it was "missing", so a committed verdict write was reverted.
        _source, case_path, _state = self.copy_of("after-commit", "moved")
        self.assertTrue(pending_case_json_write_path(case_path).exists())
        self.assertTrue(load_case_payload(case_path)["bookmarks"][0]["review"]["include_in_report"])
        _settle(case_path)
        self.assertTrue(self.included(case_path))
        self.assertFalse(pending_case_json_write_path(case_path).exists())
        self.assertEqual(_rejected(case_path), [])

    def test_a_moved_folder_puts_back_a_write_its_db_never_committed_and_only_there(self) -> None:
        source, case_path, state = self.copy_of("before-commit", "moved")
        original_case = Path(state["case_path"])
        original_before = original_case.read_bytes()
        self.assertTrue(self.included(case_path))
        _settle(case_path)
        self.assertEqual(case_path.read_text(encoding="utf-8"), state["case"])
        self.assertEqual(audit_path_for(case_path).read_text(encoding="utf-8"), state["audit"])
        # WHY: the folder it was moved from is not the case's any more; no evidence file is written there.
        self.assertEqual(original_case.read_bytes(), original_before)
        self.assertTrue(pending_case_json_write_path(original_case).exists())

    def test_a_record_copied_from_another_case_is_set_aside_and_writes_nowhere(self) -> None:
        source, case_path, state = self.copy_of("before-commit", "other-case")
        save_case_payload(case_path, {**json.loads(state["case"]), "title": "this case's own later edit"})
        this_case = case_path.read_bytes()
        original_case = Path(state["case_path"])
        original_before = original_case.read_bytes()
        _settle(case_path)
        self.assertEqual(case_path.read_bytes(), this_case)
        self.assertEqual(original_case.read_bytes(), original_before)
        self.assertEqual(len(_rejected(case_path)), 1)

    def test_a_symbolic_link_in_place_of_the_audit_receipt_is_refused_not_followed(self) -> None:
        _source, case_path, _state = self.copy_of("before-commit", "linked-receipt")
        outside = case_path.parent.parent / "outside-receipt.json"
        outside.write_text("untouched", encoding="utf-8")
        receipt = audit_path_for(case_path)
        receipt.unlink()
        receipt.symlink_to(outside)
        _settle(case_path)
        self.assertEqual(outside.read_text(encoding="utf-8"), "untouched")
        self.assertTrue(receipt.is_symlink())
        self.assertEqual(len(_rejected(case_path)), 1)

    def test_a_read_neither_waits_for_a_writer_nor_writes_and_answers_what_the_db_committed(self) -> None:
        _source, case_path, state = self.copy_of("before-commit", "read-while-locked")
        on_disk = case_path.read_bytes()
        holder = subprocess.Popen(
            [sys.executable, "-c", _HOLD_LOCK, str(case_path), "8"],
            cwd=REPO,
            env={**os.environ, "PYTHONPATH": str(REPO)},
            stdout=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(holder.stdout.close)
        self.addCleanup(holder.wait, 30)
        self.assertEqual(holder.stdout.readline().strip(), "locked")
        started = time.monotonic()
        payload = load_case_payload(case_path)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 3.0)
        # WHY: the DB never committed the include verdict, so the read answers the case JSON as it was before it.
        self.assertFalse(payload["bookmarks"][0]["review"]["include_in_report"])
        self.assertEqual(json.loads(state["case"])["bookmarks"][0]["review"], payload["bookmarks"][0]["review"])
        self.assertEqual(case_path.read_bytes(), on_disk)
        self.assertTrue(pending_case_json_write_path(case_path).exists())


if __name__ == "__main__":
    unittest.main()
