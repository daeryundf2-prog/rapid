from __future__ import annotations

import json
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import uvicorn

from rapidtriage.api.app import artifact_filter, create_app
from rapidtriage.artifacts import media
from rapidtriage.core import search_budget, search_fts
from rapidtriage.core.client_waiting import (
    CLIENT_GONE,
    ClientGone,
    raise_if_client_gone,
)
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.search import run_unified_search, sources
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "token-1234567890"
WAIT = 30


class ClickTests(unittest.TestCase):
    """Each row that is looked at asks for the counts of the rows around it, and the next click drops them."""

    @classmethod
    def setUpClass(cls) -> None:
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.addClassCleanup(folder.cleanup)
        evidence, cls.output = Path(folder.name) / "evidence", Path(folder.name) / "out"
        evidence.mkdir()
        (evidence / "memo.txt").write_text("contract zebrafish signed", encoding="utf-8")
        (evidence / "letter.eml").write_text("From: a@example.com\nTo: b@example.com\nSubject: contract\n\nzebrafish\n", encoding="utf-8")
        cls.summary = run_triage_mode(evidence, mode="fraud", output_dir=cls.output)

    def test_searches_at_once_read_the_term_list_one_after_another(self) -> None:
        read = search_fts._read_vocabulary
        reading: list[str] = []
        together = threading.Event()
        first, second, go_on = threading.Event(), threading.Event(), threading.Event()

        def slow_read(connection: object, database: Path, table: str) -> object:
            if table in reading:
                together.set()
            reading.append(table)
            first.set()
            self.assertTrue(go_on.wait(WAIT))
            try:
                return read(connection, database, table)
            finally:
                reading.remove(table)

        found: list[int] = []

        def search(word: str) -> None:
            found.append(len(run_unified_search(self.summary, [word])["matches"]))

        with (
            patch.object(search_fts, "_read_vocabulary", slow_read),
            patch.object(search_budget, "raise_if_client_gone", lambda: second.set() if threading.current_thread() is other else None),
        ):
            one, other = (threading.Thread(target=search, args=(word,)) for word in ("zebrafish", "contract"))
            one.start()
            self.assertTrue(first.wait(WAIT))
            other.start()
            self.assertTrue(second.wait(WAIT), "the second search waits for the first")
            go_on.set()
            one.join(WAIT)
            other.join(WAIT)
        self.assertFalse(together.is_set())
        self.assertEqual(len(found), 2)
        self.assertTrue(all(found), found)

    def test_the_time_of_the_term_list_is_not_the_time_of_the_scan(self) -> None:
        now = [100.0]
        with patch.object(search_budget.time, "monotonic", lambda: now[0]):
            budget = search_budget.SearchBudget(20.0)
            scan = budget.start_source("documents", sources_left=2)
            before = budget.deadline, scan.deadline
            with budget.preparing(threading.Lock()):
                now[0] += 12
            self.assertEqual((budget.deadline, scan.deadline), tuple(moment + 12 for moment in before))
            self.assertTrue(scan.tick())

    def test_a_search_that_waits_for_the_term_list_ends_with_its_client(self) -> None:
        held, gone = threading.Lock(), threading.Event()
        gone.set()
        token = CLIENT_GONE.set(gone)
        self.addCleanup(CLIENT_GONE.reset, token)
        with held, self.assertRaises(ClientGone), search_budget.SearchBudget(20.0).preparing(held):
            pass

    def test_a_closed_search_is_no_unread_document(self) -> None:
        photo = self.output.parent / "scan.png"
        photo.write_bytes(b"")
        files = self.output.parent / "files.json"
        files.write_text(json.dumps({"candidates": [{"path": str(photo), "name": photo.name}]}), encoding="utf-8")
        engine = SimpleNamespace(get_tesseract_version=lambda: "5")
        with patch.dict(sys.modules, {"cv2": SimpleNamespace(), "pytesseract": engine}):
            with patch.object(sources, "extract_text", side_effect=ClientGone), self.assertRaises(ClientGone):
                sources.search_docs(self.summary["outputs"], ["zebrafish"], limit=5)
            with patch.object(media, "opencv_decode_refusal", side_effect=ClientGone), self.assertRaises(ClientGone):
                sources.search_ocr({"files": str(files)}, ["zebrafish"], limit=5)
            engine.get_tesseract_version = Mock(side_effect=ClientGone)
            with self.assertRaises(ClientGone):
                sources.search_ocr({"files": str(files)}, ["zebrafish"], limit=5)

    def test_a_list_whose_client_has_gone_is_not_read_to_its_end(self) -> None:
        store = RunJobStore()
        self.addCleanup(store._executor.shutdown)
        run = store.import_completed_run(self.output).run_id
        server = uvicorn.Server(uvicorn.Config(create_app(store, auth_token=TOKEN), port=0, log_level="warning", lifespan="off"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, WAIT)
        self.addCleanup(setattr, server, "should_exit", True)
        deadline = time.monotonic() + WAIT
        while not server.started:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        reading, stopped = threading.Event(), threading.Event()

        def stop_with_the_client() -> None:
            reading.set()
            gone = CLIENT_GONE.get()
            self.assertTrue(gone is not None and gone.wait(WAIT))
            stopped.set()
            raise_if_client_gone()

        with patch.object(artifact_filter, "raise_if_client_gone", stop_with_the_client):
            port = server.servers[0].sockets[0].getsockname()[1]
            with socket.create_connection(("127.0.0.1", port), timeout=WAIT) as client:
                client.sendall(
                    f"GET /api/runs/{run}/artifacts?kind=email&path_contains=letter HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                    f"X-RapidTriage-Token: {TOKEN}\r\n\r\n".encode()
                )
                self.assertTrue(reading.wait(WAIT), "the list reads rows")
            self.assertTrue(stopped.wait(WAIT), "the closed request reaches the reader")


if __name__ == "__main__":
    unittest.main()
