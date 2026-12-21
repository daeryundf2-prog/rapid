"""A case JSON is written and hashed as the same bytes on every platform, and a link in its place is refused at once.

WHY (round-15 review): on Windows the text-mode write turned every ``\\n`` of case.json into ``\\r\\n``, so the
file on disk never hashed to the ``written_sha256`` of its pending record; the reader then ignored the
record as untrusted and served verdicts the case DB had not committed. A dangling link in place of
case.json made the reader retry for a second and answer a 503 "try again" that could never clear.
"""

from __future__ import annotations

import json
import os
import pathlib
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import case_json_store
from rapidtriage.core.case import load_case_payload, save_case_payload
from rapidtriage.core.case_json_store import (
    CaseJsonLinkError,
    locked_case_json,
    pending_case_json_write_path,
    read_committed_case_json,
    refuse_linked_case_json,
    save_case_json_pending_commit,
)
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

HAS_FASTAPI = True
try:
    from fastapi import HTTPException
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

TOKEN = "0123456789abcdef0123456789abcdef"
_REAL_OPEN = pathlib.Path.open


def _windows_text_open(self, mode="r", buffering=-1, encoding=None, errors=None, newline=None):
    """``Path.open`` as on Windows: a text handle opened with ``newline=None`` writes ``\\r\\n`` for ``\\n``."""
    if "b" not in mode and newline is None and any(flag in mode for flag in "wax"):
        newline = "\r\n"
    return _REAL_OPEN(self, mode, buffering, encoding, errors, newline)


def _case(title: str) -> dict[str, object]:
    return {"command": "case", "case_id": "case-1", "title": title, "bookmarks": []}


class _Reparse:
    """An lstat result as Windows reports a junction or symbolic link: ``FILE_ATTRIBUTE_REPARSE_POINT`` set."""

    st_file_attributes = 0x400

    def __init__(self, real: os.stat_result) -> None:
        self._real = real

    def __getattr__(self, name: str) -> object:
        return getattr(self._real, name)


class CaseJsonNewlineTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.case_dir = Path(temp.name)
        self.case_path = self.case_dir / "rapidtriage-case.json"
        self.database = self.case_dir / "rapidtriage-case.db"

    def test_an_uncommitted_write_is_not_served_when_the_platform_translates_newlines(self) -> None:
        with mock.patch.object(pathlib.Path, "open", _windows_text_open):
            save_case_payload(self.case_path, _case("committed"))
            with locked_case_json(self.case_path):
                save_case_json_pending_commit(self.case_path, _case("uncommitted"), database=self.database, token=TOKEN)
            # WHY: the bytes on disk are the bytes hashed into written_sha256, whatever the platform's line ending.
            self.assertNotIn(b"\r\n", self.case_path.read_bytes())
            self.assertNotIn(b"\r\n", pending_case_json_write_path(self.case_path).read_bytes())
            # WHY: the SQLite DB never committed the token, so the reader answers the case JSON the record saved.
            self.assertEqual(json.loads(read_committed_case_json(self.case_path) or "{}")["title"], "committed")
            with locked_case_json(self.case_path):
                pass
        self.assertEqual(load_case_payload(self.case_path)["title"], "committed")
        self.assertFalse(pending_case_json_write_path(self.case_path).exists())
        self.assertEqual(list(self.case_dir.glob("*.rejected-*")), [])

    def test_a_case_json_with_crlf_from_an_older_writer_is_hashed_as_its_bytes(self) -> None:
        self.case_path.write_bytes(json.dumps(_case("older"), indent=2).replace("\n", "\r\n").encode("utf-8"))
        with locked_case_json(self.case_path):
            save_case_json_pending_commit(self.case_path, _case("uncommitted"), database=self.database, token=TOKEN)
        self.assertEqual(json.loads(read_committed_case_json(self.case_path) or "{}")["title"], "older")
        with locked_case_json(self.case_path):
            pass
        # WHY: the restore puts back the exact bytes the record saved, carriage returns included.
        self.assertIn(b"\r\n", self.case_path.read_bytes())
        self.assertEqual(load_case_payload(self.case_path)["title"], "older")


class CaseJsonLinkTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.case_dir = Path(temp.name)
        self.case_path = self.case_dir / "rapidtriage-case.json"

    def test_a_dangling_link_is_refused_at_once_not_retried(self) -> None:
        os.symlink(self.case_dir / "missing.json", self.case_path)
        started = time.monotonic()
        with self.assertRaises(CaseJsonLinkError):
            read_committed_case_json(self.case_path)
        self.assertLess(time.monotonic() - started, 0.2)

    def test_a_link_to_a_real_case_json_is_not_read_through(self) -> None:
        outside = self.case_dir / "elsewhere.json"
        save_case_payload(outside, _case("elsewhere"))
        os.symlink(outside, self.case_path)
        with self.assertRaises(CaseJsonLinkError):
            read_committed_case_json(self.case_path)

    @unittest.skipUnless(HAS_FASTAPI, "fastapi not installed")
    def test_the_console_answers_a_linked_case_json_with_409_not_a_503_retry(self) -> None:
        from rapidtriage.api.app.runops import load_case_payload_or_empty

        os.symlink(self.case_dir / "missing.json", self.case_path)
        with self.assertRaises(HTTPException) as raised:
            load_case_payload_or_empty(self.case_path)
        self.assertEqual(raised.exception.status_code, 409)
        self.assertIn("심볼릭 링크", str(raised.exception.detail))

    def test_a_windows_reparse_point_is_refused_without_o_nofollow(self) -> None:
        save_case_payload(self.case_path, _case("current"))
        real_lstat = os.lstat

        def lstat(path, *args, **kwargs):
            status = real_lstat(path, *args, **kwargs)
            return _Reparse(status) if Path(path).name == self.case_path.name else status

        # WHY: on Windows O_NOFOLLOW is 0; a junction or link is known only by its reparse-point attribute in the stat bytes.
        with mock.patch.object(case_json_store.os, "O_NOFOLLOW", 0, create=True), mock.patch.object(
            case_json_store.os, "lstat", lstat
        ):
            with self.assertRaises(CaseJsonLinkError):
                read_committed_case_json(self.case_path)
            with self.assertRaises(CaseJsonLinkError):
                refuse_linked_case_json(self.case_path)

    def test_a_pending_record_that_is_a_windows_reparse_point_is_set_aside(self) -> None:
        save_case_payload(self.case_path, _case("current"))
        pending = pending_case_json_write_path(self.case_path)
        pending.write_text("{}", encoding="utf-8")
        real_lstat = os.lstat

        def lstat(path, *args, **kwargs):
            status = real_lstat(path, *args, **kwargs)
            return _Reparse(status) if Path(path).name == pending.name else status

        with (
            mock.patch.object(case_json_store.os, "lstat", lstat),
            self.assertLogs(case_json_store.LOGGER, "WARNING") as logs,
            locked_case_json(self.case_path),
        ):
            pass
        # WHY: refused for being a link, before its bytes are read.
        self.assertIn("symbolic link", "\n".join(logs.output))
        self.assertFalse(pending.exists())
        self.assertEqual(len(list(self.case_dir.glob("*.pending.rejected-*.json"))), 1)
        self.assertEqual(load_case_payload(self.case_path)["title"], "current")


if __name__ == "__main__":
    unittest.main()
