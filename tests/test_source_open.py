"""Search hits open their source, paths outside the evidence stay refused, and mail attachments are saved whole."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock
from urllib.parse import unquote

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app, mailbox_items
from rapidtriage.api.app.email import attachment_file
from rapidtriage.api.app.routes_runs import extract
from rapidtriage.cli import main
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.search_index.row_values import BuildContext
from rapidtriage.core.source_paths import (
    AmbiguousEvidencePathError,
    expand_evidence_path,
)
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.msg_builder import msg_file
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
        innermost = pst_mail("더 안쪽", submitted="2026-01-07T00:00:00", attachments=[attached("단가.xlsx", b"price")])
        inner = pst_mail("붙은 메일", submitted="2026-01-06T00:00:00", attachments=[attached("계약.hwp", BIG), attached_mail("원본", innermost)])
        outer = pst_mail(
            "MSG 견적",
            "비밀유지 MSG",
            submitted="2025-12-01T00:00:00",
            recipients=[{0x0C15: 1, 0x3001: "이영희", 0x3003: "lee@example.test"}],
            attachments=[attached("큰.bin", BIG), attached("전달.msg", msg_file(inner)), attached_mail("포함", inner)],
        )
        (docs / "단독.msg").write_bytes(msg_file(outer))
        with zipfile.ZipFile(docs / "묶음.zip", "w") as archive:
            archive.writestr("안/단독.msg", msg_file(outer))
        (docs / "msg첨부.eml").write_bytes(mail("MSG 첨부", "본문", 전달__msg=msg_file(inner)))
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
        self.assertEqual({row["title"] for row in rows}, {"메모.txt", "보고", "압축", "견적", "MSG 견적"})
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

    def save(self, path: str, message: int = 1, attachment: int = 1, within: tuple[int, ...] = ()):
        params = {"path": path, "message_index": message, "attachment_index": attachment, "download": 1, "within": list(within)}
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
        target, params = self.last_export()
        self.assertEqual(target, path)
        self.assertEqual(params["sha256"], hashlib.sha256(b"second").hexdigest())

    def last_export(self) -> tuple[str, dict]:
        with sqlite3.connect(self.out / "rapidtriage-case.db") as connection:
            target, params = connection.execute(
                "SELECT target_id, params_json FROM audit_event WHERE action = ? ORDER BY id DESC",
                (attachment_file.ATTACHMENT_EXPORT_ACTION,),
            ).fetchone()
        connection.close()
        return target, json.loads(params)

    def test_msg_attachments_are_saved_alone_in_a_zip_and_in_an_attached_mail(self) -> None:
        alone, zipped = str(self.docs / "단독.msg"), f"{self.docs / '묶음.zip'}::안/단독.msg"
        attached_to_eml = str(self.docs / "msg첨부.eml")
        cases = [
            *((path, 1, (), "큰.bin", BIG) for path in (alone, zipped)),
            *((path, 1, (number,), "계약.hwp", BIG) for path in (alone, zipped) for number in (2, 3)),
            (alone, 1, (2, 2), "단가.xlsx", b"price"),
            (attached_to_eml, 1, (1,), "계약.hwp", BIG),
            (attached_to_eml, 1, (1, 2), "단가.xlsx", b"price"),
        ]
        for path, attachment, within, name, content in cases:
            with self.subTest(path=path, within=within):
                saved = self.save(path, 1, attachment, within)
                self.assertEqual((saved.status_code, saved.content == content), (200, True))
                self.assertEqual(unquote(saved.headers["content-disposition"].partition("''")[2]), name)
                self.assertEqual(saved.headers["x-rapidtriage-sha256"], hashlib.sha256(content).hexdigest())
                self.assertEqual(saved.headers["x-rapidtriage-recorded"], "yes")
                target, params = self.last_export()
                self.assertEqual((target, params["filename"], params.get("within", [])), (path, name, list(within)))
                self.assertEqual(params["sha256"], hashlib.sha256(content).hexdigest())
        whole = self.save(alone, 1, 2)
        self.assertTrue(whole.content.startswith(b"\xd0\xcf\x11\xe0"))
        self.assertEqual(self.save(alone, 1, 1, (1,)).status_code, 404)
        self.assertEqual(self.save(alone, 1, 9, (2,)).status_code, 404)
        self.assertEqual(self.save(alone, 2).status_code, 404)
        with mock.patch.object(attachment_file, "SAVED_ATTACHMENT_MAX_BYTES", 1000):
            self.assertEqual([self.save(alone).status_code, self.save(alone, 1, 1, (2,)).status_code], [413, 413])
        bare = self.client.get(f"{self.url}/source-email-attachment", params={"path": alone, "attachment_index": 1, "within": 2})
        self.assertEqual(bare.status_code, 400)

    def test_the_mail_view_lists_the_attachments_of_attached_mails(self) -> None:
        def listed(path: str) -> list[list[tuple[object, ...]]]:
            preview = self.client.get(f"{self.url}/source-preview", params={"path": path}).json()
            return [
                [(row["within"], row["index"], row["filename"], row["size"], row["enclosed_in"]) for row in found.get("enclosed_attachments", [])]
                for found in preview["email"]["messages"][0]["attachments"]
            ]

        def expected(number: int) -> list[tuple[object, ...]]:
            return [([number], 1, "계약.hwp", len(BIG), ""), ([number], 2, "원본", None, ""), ([number, 2], 1, "단가.xlsx", 5, "원본")]

        self.assertEqual(listed(str(self.docs / "단독.msg")), [[], expected(2), expected(3)])
        self.assertEqual(listed(str(self.docs / "msg첨부.eml")), [expected(1)])

    def test_msg_mails_are_counted_once_and_sorted_by_time_with_the_others(self) -> None:
        params = {"kind": "email", "artifact_type": "email-message", "limit": 100, "sort": "timestamp"}
        for _attempt in range(300):
            rows = self.client.get(f"{self.url}/artifacts", params=params).json()["artifacts"]["email"]["artifacts"]
            if rows:
                break
            time.sleep(0.1)
        found = [row["details"] for row in rows if row["details"].get("source_format") == "msg"]
        self.assertEqual([(row["subject"], row.get("archive_entry_name")) for row in found], [("MSG 견적", None), ("MSG 견적", "안/단독.msg")])
        times = [row["details"]["sent_at"] for row in rows if row["details"]["sent_at"]]
        self.assertEqual([sent[:19] for sent in times], sorted(sent[:19] for sent in times))
        self.assertEqual(times[0], "2025-12-01T00:00:00Z")
        for row in found:
            self.assertEqual((row["from"], row["to"]), ("김철수 <kim@example.test>", "이영희 <lee@example.test>"))
            self.assertEqual((row["attachment_count"], row["folder"]), (3, ""))
        tree = self.client.get(f"{self.url}/tree").json()
        self.assertEqual(self.type_count(tree, "email-message"), len(rows))

    @classmethod
    def type_count(cls, node: object, artifact_type: str) -> int | None:
        if isinstance(node, dict):
            if node.get("kind") == "email" and isinstance(node.get("artifact_type_counts"), dict):
                return node["artifact_type_counts"].get(artifact_type)
            node = list(node.values())
        found = (cls.type_count(item, artifact_type) for item in node) if isinstance(node, list) else ()
        return next((count for count in found if count is not None), None)

    def test_a_large_outlook_attachment_is_cited_by_its_stored_hash(self) -> None:
        params = {"path": self.pst_item(), "attachment_index": 1}
        package = self.client.get(f"{self.url}/source-email-attachment", params=params).json()
        self.assertGreater(len(BIG), mailbox_items.SHOWN_ATTACHMENT_BYTES)
        self.assertEqual((package["size"], package["hashes"]["sha256"]), (len(BIG), hashlib.sha256(BIG).hexdigest()))

    def test_an_attachment_of_a_mailbox_in_a_zip_is_saved(self) -> None:
        packed = self.docs / "보관.zip"
        with zipfile.ZipFile(packed, "w") as archive:
            archive.write(self.docs / "o.pst", "메일/o.pst")
        self.addCleanup(packed.unlink)
        path = f"{packed}::메일/o.pst::{self.pst_item().partition('::')[2]}"
        saved = self.save(path)
        self.assertEqual((saved.status_code, saved.content == BIG), (200, True))
        self.assertEqual(self.last_export()[0], path)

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

    def test_two_extractions_of_one_moment_keep_their_own_record(self) -> None:
        moment = mock.Mock(wraps=extract.dt.datetime)
        moment.now.return_value = extract.dt.datetime(2026, 1, 2, tzinfo=extract.dt.timezone.utc)
        answers = []
        with mock.patch.object(extract.dt, "datetime", moment):
            for name in ("메모.txt", "보고.eml"):
                answers.append(self.client.post(f"{self.url}/extract", json={"rows": [{"path": f"\\C\\Users\\kim\\{name}"}]}).json())
        self.assertEqual(len({answer["name"] for answer in answers}), 2)
        for answer, name in zip(answers, ("메모.txt", "보고.eml"), strict=True):
            record = json.loads((Path(answer["output_dir"]) / "rapidtriage-extract-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual([Path(entry["original_path"]).name for entry in record["entries"]], [name])
            self.assertEqual(self.client.get(answer["download_url"]).status_code, 200)


if __name__ == "__main__":
    unittest.main()
