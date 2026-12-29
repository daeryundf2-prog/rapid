"""A named pipe with a document name is listed with its reason and not opened, so the docs stage ends."""

from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path

from rapidtriage.core.docs import run_docs_search


@unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes need a POSIX system")
class SpecialFileDocumentTests(unittest.TestCase):
    def test_named_pipe_is_listed_unread_and_the_search_ends(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "Documents").mkdir()
            (root / "Documents" / "ok.txt").write_text("password\n", encoding="utf-8")
            pipe = root / "Documents" / "pipe.txt"
            os.mkfifo(pipe)
            result: dict[str, object] = {}
            worker = threading.Thread(target=lambda: result.update(run_docs_search(root, ["password"])), daemon=True)
            worker.start()
            worker.join(30)
            if worker.is_alive():
                # WHY: a reader stuck in open(2) on the evidence pipe has to be released before the folder can be removed.
                os.close(os.open(pipe, os.O_WRONLY | os.O_NONBLOCK))
                worker.join(10)
                self.fail("the docs search blocked on the named pipe")
        found = {Path(str(row["path"])).name: row for row in result["candidates"]}
        self.assertEqual(sorted(found), ["ok.txt", "pipe.txt"])
        self.assertEqual(found["ok.txt"]["text_status"], "ok")
        self.assertEqual(
            (found["pipe.txt"]["text_status"], found["pipe.txt"]["text_reason"], found["pipe.txt"]["matched"]),
            ("no-text", "일반 파일이 아니라 내용을 읽지 않음: 이름 있는 파이프(FIFO)", False),
        )


if __name__ == "__main__":
    unittest.main()
