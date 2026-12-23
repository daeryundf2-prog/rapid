"""Search hits open their source, paths outside the evidence stay refused, and mail attachments are saved whole."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import unquote

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app, mailbox_items
from rapidtriage.api.app.email import attachment_file
from rapidtriage.cli import main
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.search_index.row_values import BuildContext
from rapidtriage.core.source_paths import (
    AmbiguousEvidencePathError,
    expand_evidence_path,
)
from tests.pst_builder import PstBuilder, attached, attached_mail
from tests.pst_builder import mail as pst_mail
from tests.test_mail_in_zip import mail, write_zip

BIG = bytes(range(256)) * 6000
LARGE_TEXT = b"0123456789abcdef" * 400_000


class EvidencePathTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name).resolve()
        self.root = self.base / "ev"
        (self.root / "Users").mkdir(parents=True)
        (self.root / "Users" / "a.zip").write_bytes(b"PK")
        (self.base / "secret.txt").write_text("x", encoding="utf-8")

    def test_a_path_written_from_the_evidence_root_gets_its_root_back(self) -> None:
        full = str(self.root / "Users" / "a.zip")
        self.assertEqual(expand_evidence_path("\\Users\\a.zip", [self.root]), full)
        self.assertEqual(expand_evidence_path("/Users/a.zip::안/메모.txt", [self.root]), f"{full}::안/메모.txt")

    def test_other_paths_stay_as_they_are(self) -> None:
        for path in ("\\..\\secret.txt", "\\none.txt", "\\\\host\\share\\a.zip", "Users/a.zip", "\\", "", str(self.base / "secret.txt")):
            self.assertEqual(expand_evidence_path(path, [self.root]), path)

    def test_a_path_two_roots_hold_is_never_guessed(self) -> None:
        other = self.base / "stage"
        (other / "Users").mkdir(parents=True)
        (other / "Users" / "a.zip").write_bytes(b"other")
        with self.assertRaises(AmbiguousEvidencePathError):
            expand_evidence_path("\\Users\\a.zip", [self.root, other])

    def test_the_index_strips_a_root_only_at_a_folder_boundary(self) -> None:
        context = BuildContext(output_dir=self.base, roots=["c:\\ev"], domain_of=lambda *_: "", timeline={})
        self.assertEqual(context.evidence_path("C:\\EV\\a.txt"), "\\a.txt")
        self.assertEqual(context.evidence_path("C:\\ev-run\\a.txt"), "C:\\ev-run\\a.txt")


class RunSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.base = Path(folder.name).resolve()
        cls.root = cls.base / "ev"
        docs = cls.root / "C" / "Users" / "kim"
        docs.mkdir(parents=True)
        (docs / "메모.txt").write_text("비밀유지 메모", encoding="utf-8")
        (docs / "보고.eml").write_bytes(mail("보고", "비밀유지 본문", 보고서__txt=LARGE_TEXT))
        (docs / "box.mbox").write_bytes(
            b"From a\n" + mail("첫째") + b"\n\nFrom b\n" + mail("둘째", 둘__txt=b"second")
        )
        write_zip(docs / "백업.zip", {"안/메일.eml": mail("압축", "비밀유지 압축", 압축__txt=b"zipped")})
        builder = PstBuilder()
        builder.message(
            builder.folder("받은 편지함"),
            pst_mail(
                "견적",
                "비밀유지 견적",
                attachments=[attached("..\\큰 파일\u202e.bin", BIG), attached_mail("전달", pst_mail("원래 메일", "안쪽"))],
            ),
        )
        (docs / "o.pst").write_bytes(builder.build())
        (cls.base / "secret.txt").write_text("비밀", encoding="utf-8")
        cls.out = cls.base / "ev-run"
        assert main(["run", str(cls.root), "--mode", "fraud", "--output-dir", str(cls.out)]) == 0
        cls.client = TestClient(
            create_app(RunJobStore(), auth_token="t", case_db_roots=[str(cls.base)]), headers={"X-RapidTriage-Token": "t"}
        )
        cls.addClassCleanup(cls.client.close)
        run = cls.client.post("/api/runs/import", json={"output_dir": str(cls.out)}).json()["run_id"]
        cls.url = f"/api/runs/{run}"
        cls.client.post(f"{cls.url}/search/index/build", json={})
        for _attempt in range(300):
            if cls.client.get(f"{cls.url}/search/index").json()["status"] == "ready":
                break
            time.sleep(0.1)
        cls.docs = docs

    def status(self, path: str) -> int:
        return self.client.get(f"{self.url}/source-preview", params={"path": path}).status_code

    def test_every_hit_opens_by_the_index_path_and_by_the_full_path(self) -> None:
        rows = self.client.post(f"{self.url}/search/query", json={"q": "비밀유지"}).json()["rows"]
        self.assertEqual({row["title"] for row in rows}, {"메모.txt", "보고", "압축", "견적"})
        for row in rows:
            self.assertTrue(row["path"].startswith("\\C\\") or row["path"].startswith("/C/"), row["path"])
            self.assertTrue(row["source_path"].startswith(str(self.docs)), row["source_path"])
            self.assertEqual((self.status(row["path"]), self.status(row["source_path"])), (200, 200), row["path"])

    def test_a_path_outside_the_evidence_stays_refused(self) -> None:
        for path in ("\\..\\secret.txt", "/../secret.txt", str(self.base / "secret.txt"), "\\C\\..\\..\\secret.txt", "\\\\host\\share\\x"):
            self.assertIn(self.status(path), (403, 404), path)
        self.assertEqual(self.status("\\rapidtriage-run-summary.json"), 404 if self.docs.drive else 403)

    def test_rows_of_a_search_can_be_extracted(self) -> None:
        for path, expected in (("\\C\\Users\\kim\\메모.txt", 200), ("\\..\\secret.txt", 403)):
            answer = self.client.post(f"{self.url}/extract", json={"rows": [{"path": path}]})
            self.assertEqual(answer.status_code, expected, answer.text)

    def save(self, path: str, message: int = 1, attachment: int = 1):
        params = {"path": path, "message_index": message, "attachment_index": attachment, "download": 1}
        return self.client.get(f"{self.url}/source-email-attachment", params=params)

    def pst_item(self) -> str:
        rows = self.client.get(f"{self.url}/artifacts", params={"kind": "email", "limit": 100}).json()["artifacts"]["email"]["artifacts"]
        return next(row["path"] for row in rows if row["artifact_type"] == "email-message" and "o.pst::" in row["path"])

    def test_attachments_are_saved_whole_with_their_name_and_hash(self) -> None:
        item = self.pst_item()
        cases = [
            (str(self.docs / "보고.eml"), 1, 1, "보고서.txt", LARGE_TEXT),
            (str(self.docs / "box.mbox"), 2, 1, "둘.txt", b"second"),
            (f"{self.docs / '백업.zip'}::안/메일.eml", 1, 1, "압축.txt", b"zipped"),
            (item, 1, 1, "큰 파일.bin", BIG),
        ]
        for path, message, attachment, name, content in cases:
            saved = self.save(path, message, attachment)
            self.assertEqual((saved.status_code, saved.content == content), (200, True), path)
            self.assertEqual(unquote(saved.headers["content-disposition"].partition("''")[2]), name)
            self.assertEqual(saved.headers["x-rapidtriage-sha256"], hashlib.sha256(content).hexdigest())
            self.assertEqual(saved.headers["content-type"], "application/octet-stream")
        inner = self.save(item, 1, 2)
        self.assertEqual(unquote(inner.headers["content-disposition"].partition("''")[2]), "전달.eml")
        self.assertIn(b"Subject:", inner.content)

    def test_a_saved_attachment_leaves_an_audit_event(self) -> None:
        path = str(self.docs / "box.mbox")
        saved = self.save(path, 2)
        self.assertEqual(saved.headers["x-rapidtriage-recorded"], "yes")
        with sqlite3.connect(self.out / "rapidtriage-case.db") as connection:
            target, params = connection.execute(
                "SELECT target_id, params_json FROM audit_event WHERE action = ? ORDER BY id DESC",
                (attachment_file.ATTACHMENT_EXPORT_ACTION,),
            ).fetchone()
        connection.close()
        self.assertEqual(target, path)
        self.assertEqual(json.loads(params)["sha256"], hashlib.sha256(b"second").hexdigest())

    def test_a_large_outlook_attachment_is_cited_by_its_stored_hash(self) -> None:
        params = {"path": self.pst_item(), "attachment_index": 1}
        package = self.client.get(f"{self.url}/source-email-attachment", params=params).json()
        self.assertGreater(len(BIG), mailbox_items.SHOWN_ATTACHMENT_BYTES)
        self.assertEqual((package["size"], package["hashes"]["sha256"]), (len(BIG), hashlib.sha256(BIG).hexdigest()))

    def test_what_cannot_be_saved_is_refused_with_a_reason(self) -> None:
        self.assertEqual(self.save(str(self.docs / "box.mbox"), 3).status_code, 404)
        self.assertEqual(self.save(str(self.docs / "보고.eml"), 1, 9).status_code, 404)
        self.assertEqual(self.save(str(self.docs / "메모.txt")).status_code, 400)
        self.assertIn(self.save(str(self.base / "secret.txt")).status_code, (403, 404))
        with mock.patch.object(attachment_file, "SAVED_ATTACHMENT_MAX_BYTES", 1000):
            refused = self.save(self.pst_item())
        self.assertEqual(refused.status_code, 413)
        self.assertIn("1,000바이트", refused.json()["detail"])
        with mock.patch.object(attachment_file, "SAVED_MESSAGE_MAX_BYTES", 1000):
            self.assertEqual(self.save(str(self.docs / "보고.eml")).status_code, 413)


if __name__ == "__main__":
    unittest.main()
