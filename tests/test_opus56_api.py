"""API and viewer defects found by the 1222 full review: evidence missed, misread, exposed or shown as complete."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import sqlite3
import tempfile
import time
import unicodedata
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar
from unittest import mock
from urllib.parse import quote

try:
    from fastapi.testclient import TestClient
except ModuleNotFoundError as exc:
    raise unittest.SkipTest("fastapi is required for RapidTriage API tests") from exc

from PIL import Image

from rapidtriage.api.app import analysis_kinds, create_app, files_ntfs
from rapidtriage.api.app.body_limit import DEFAULT_MAX_BODY_BYTES, max_body_bytes
from rapidtriage.api.app.case_workspace import CaseWorkspace
from rapidtriage.api.app.runops import build_source_search
from rapidtriage.artifacts import media
from rapidtriage.core.crash import (
    list_crash_reports,
    read_crash_report,
    write_crash_report,
)
from rapidtriage.core.jobs import RunJob, RunJobStore, RunRequest
from rapidtriage.core.ocr_queue import build_ocr_queue
from rapidtriage.core.safe_xml import safe_xml_fromstring
from rapidtriage.core.source_reader import (
    build_source_read_preview,
    search_plain_text_source_stream,
)
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "opus56-api-test-token"
SECRET = "TOP SECRET OUTSIDE THE EVIDENCE"
MBOX_SEPARATOR = b"From a@b Sat Jan  3 01:05:34 2026\n"
FAR = 10**30


def sqlite_file(path: Path, *statements: object) -> Path:
    connection = sqlite3.connect(path)
    try:
        for statement in statements:
            sql, rows = statement if isinstance(statement, tuple) else (statement, None)
            if rows is None:
                connection.execute(sql)
            else:
                connection.executemany(sql, rows)
        connection.commit()
    finally:
        connection.close()
    return path


def attachment_mail(index: int, payload: bytes) -> bytes:
    return (
        b"From: a@b\nSubject: m%d\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=B\n\n--B\n"
        b"Content-Type: text/plain\n\nbody\n--B\nContent-Type: application/octet-stream\n"
        b"Content-Disposition: attachment; filename=f%d.bin\nContent-Transfer-Encoding: base64\n\n" % (index, index)
        + base64.encodebytes(payload)
        + b"--B--\n"
    )


class ApiCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name).resolve()
        self.root = self.temp / "evidence"
        self.root.mkdir()
        self.store = RunJobStore()
        self.client = TestClient(
            create_app(self.store, auth_token=TOKEN),
            headers={"X-RapidTriage-Token": TOKEN},
            raise_server_exceptions=False,
        )
        self.addCleanup(self.client.close)
        self.run_id = ""

    def import_run(self, outputs: dict[str, object] | None = None, *, name: str = "out", **extra: object) -> str:
        out = self.temp / name
        out.mkdir()
        self.out = out
        summary = {"command": "run", "root": str(self.root), "output_dir": str(out), "status": "completed", "outputs": {}, "summary": {}}
        for key, payload in (outputs or {}).items():
            path = self.output(key)
            path.write_text(json.dumps(payload), encoding="utf-8")
            summary["outputs"][key] = str(path)
        (out / "rapidtriage-run-summary.json").write_text(json.dumps({**summary, **extra}), encoding="utf-8")
        self.run_id = self.store.import_completed_run(out).run_id
        return self.run_id

    def output(self, name: str) -> Path:
        return self.out / f"{name}.json"

    def get(self, path: str, /, **params: object):
        return self.client.get(f"/api/runs/{self.run_id}/{path}", params=params)

    def read(self, path: str, /, **params: object) -> dict:
        response = self.get(path, **params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def analyse(self, kind: str, options: dict[str, object]) -> dict:
        response = self.client.post(f"/api/runs/{self.run_id}/analyses", json={"kind": kind, "options": options})
        self.assertEqual(response.status_code, 202, response.text)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            state = self.read(f"analyses/{response.json()['analysis_id']}")
            if state["status"] not in {"queued", "running"}:
                return state
            time.sleep(0.02)
        self.fail(f"{kind} did not finish")


class SqliteViewerTests(ApiCase):
    def test_every_text_column_is_searched(self) -> None:
        path = sqlite_file(
            self.root / "History.db",
            "CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title VARCHAR(255), note STRING)",
            "INSERT INTO urls VALUES(1, 'https://longvarchar.example', 'sized title', 'custom type')",
            f"CREATE TABLE wide({','.join(f'c{i} TEXT' for i in range(20))})",
            "INSERT INTO wide(c15) VALUES('sixteenth column')",
        )
        for keyword in ("longvarchar", "sized", "custom", "sixteenth"):
            with self.subTest(keyword):
                self.assertEqual(build_source_search(path, [keyword], limit=10, context=20)["summary"]["match_count"], 1)

    def resumed_lines(self, path: Path, keywords: list[str], *, limit: int, **options: object) -> list[tuple]:
        token = None
        hits: list[tuple] = []
        for _ in range(100):
            payload = build_source_search(path, keywords, limit=limit, context=20, sqlite_resume_token=token, **options)
            self.assertLessEqual(len(payload["matches"]), limit)
            hits += [(item["line"], item["column"], item["keyword"]) for item in payload["matches"]]
            token = payload["summary"].get("sqlite_resume_token")
            if not token:
                return hits
        self.fail("the search never finished")

    def test_a_resumed_search_neither_loses_nor_repeats_rows(self) -> None:
        def rows(table: str) -> list[tuple[str]]:
            return [(f"{table} needle",) if i in (3, 14, 25) else ("x",) for i in range(30)]

        path = sqlite_file(
            self.root / "two.db",
            "CREATE TABLE a(body TEXT)", ("INSERT INTO a VALUES(?)", rows("a")),
            "CREATE TABLE b(body TEXT)", ("INSERT INTO b VALUES(?)", rows("b")),
            "CREATE TABLE c(body TEXT)", "INSERT INTO c VALUES('needle')",
        )
        expected = sorted([*(f"{table}:{row}" for table in "ab" for row in (4, 15, 26)), "c:1"])
        for limit in (1, 2, 50):
            with self.subTest(limit=limit):
                hits = self.resumed_lines(path, ["needle"], limit=limit, sqlite_row_scan_limit=10)
                self.assertEqual(sorted(line for line, _column, _keyword in hits), expected)

    def test_hits_of_one_row_are_not_lost_at_a_page_end(self) -> None:
        path = sqlite_file(
            self.root / "m.db", "CREATE TABLE t(a TEXT, b TEXT)", ("INSERT INTO t VALUES(?, ?)", [("needle one two", "needle two")] * 5)
        )
        for limit in (1, 3, 7, 100):
            with self.subTest(limit=limit):
                hits = self.resumed_lines(path, ["needle", "two"], limit=limit)
                self.assertEqual((len(hits), len(set(hits))), (20, 20))

    def test_one_unreadable_table_does_not_block_the_others(self) -> None:
        path = self.root / "global-messages-db.sqlite"
        connection = sqlite3.connect(path)
        try:
            connection.execute("CREATE TABLE a(body TEXT)")
            connection.execute("INSERT INTO a VALUES('needle one')")
            connection.execute("CREATE VIRTUAL TABLE mt USING fts3(x, tokenize=porter)")
            connection.execute("CREATE TABLE z(body TEXT)")
            connection.execute("INSERT INTO z VALUES('needle two')")
            connection.commit()
            connection.execute("PRAGMA writable_schema=1")
            # WHY: the SQLite format stores a tokenizer by name; Thunderbird's own one is in no other SQLite build.
            connection.execute("UPDATE sqlite_master SET sql=replace(sql, 'porter', 'mozporter') WHERE name='mt'")
            connection.commit()
        finally:
            connection.close()
        self.import_run()
        tables = {table["name"]: table for table in self.read("source-preview", path=str(path))["sqlite"]["tables"]}
        self.assertEqual((tables["a"]["row_count"], tables["z"]["row_count"]), (1, 1))
        self.assertIn("mozporter", tables["mt"]["error"])
        found = self.read("source-search", path=str(path), keyword="needle")
        self.assertEqual({item["table"] for item in found["matches"]}, {"a", "z"})
        self.assertIn("mt", found["summary"]["sqlite_truncated_tables"])

    def test_table_pages_show_values_as_stored(self) -> None:
        path = sqlite_file(
            self.root / "odd.db",
            "CREATE TABLE r(rowid TEXT, v REAL)", "INSERT INTO r VALUES('user value', 9e999)",
            "CREATE TABLE g(a INT, b TEXT GENERATED ALWAYS AS (a || 'x') STORED)", "INSERT INTO g(a) VALUES(1)",
        )
        self.import_run()

        def rows(table: str, **params: object) -> list[dict]:
            return self.read("source-sqlite-table", path=str(path), table=table, **params)["rows"]

        with self.subTest("a column named rowid"):
            self.assertEqual((rows("r")[0]["rowid"], rows("r")[0]["values"]["rowid"]), (1, "user value"))
        with self.subTest("infinity"):
            self.assertEqual(rows("r")[0]["values"]["v"], "Infinity")
        with self.subTest("generated column"):
            self.assertEqual(rows("g")[0]["values"], {"a": 1, "b": "1x"})
        with self.subTest("offset past any row"):
            self.assertEqual(rows("g", offset=FAR), [])


class TextViewerTests(ApiCase):
    def test_korean_and_utf16_text_is_shown_and_found(self) -> None:
        text = "echo 비밀번호 확인\r\n"
        (self.root / "cp949.bat").write_bytes(text.encode("cp949"))
        (self.root / "utf16.txt").write_bytes(text.encode("utf-16"))
        (self.root / "utf16.reg").write_bytes(text.encode("utf-16"))
        for codec in ("cp949", "utf-16", "utf-8-sig"):
            (self.root / f"{codec}.json").write_bytes('{"이름": "홍길동"}'.encode(codec))
        self.import_run()
        for name in ("cp949.bat", "utf16.txt", "utf16.reg"):
            with self.subTest(name):
                found = self.read("source-search", path=str(self.root / name), keyword="비밀번호")
                self.assertEqual(found["summary"]["match_count"], 1)
        self.assertIn("비밀번호", self.read("source-preview", path=str(self.root / "cp949.bat"))["text"])
        for codec in ("cp949", "utf-16", "utf-8-sig"):
            with self.subTest(codec):
                self.assertIn("홍길동", self.read("source-preview", path=str(self.root / f"{codec}.json"))["text"])

    def test_a_document_without_readable_text_is_not_a_search_without_hits(self) -> None:
        path = self.root / "scan.pdf"
        path.write_bytes(
            b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 9 9]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF"
        )
        self.import_run()
        found = self.read("source-search", path=str(path), keyword="abc")
        self.assertFalse(found["searchable"])
        self.assertIn("No searchable text", found["message"])

    def test_hits_at_a_page_end_of_a_large_file_are_kept(self) -> None:
        path = self.root / "big.log"
        path.write_bytes("비밀번호 x ".encode() * 7 + "비밀 끝".encode("cp949") + b" pad" * 20)

        def hits(limit: int) -> list[tuple]:
            token = None
            found: list[tuple] = []
            for _ in range(200):
                page = build_source_search(
                    path, ["비밀", "비밀번호"], limit=limit, context=20, max_plain_text_bytes=40, file_resume_token=token
                )
                found += [(item["offset"], item["keyword"]) for item in page["matches"]]
                token = page["summary"].get("file_resume_token")
                if not token:
                    return found
            self.fail("the search never finished")

        for limit in (1, 2, 3, 100):
            with self.subTest(limit=limit):
                found = hits(limit)
                self.assertEqual((len(found), len(set(found))), (15, 15))

    def test_the_file_reader_decodes_korean_text_in_every_window(self) -> None:
        path = self.root / "memo.txt"
        path.write_bytes(("비밀번호 확인 " * 400).encode("cp949"))
        self.assertIn("비밀번호", build_source_read_preview(path, max_chars=100_000, hex_bytes=64)["text"])
        # WHY: a CP949 character is two bytes, so an odd offset starts a window inside one.
        found = search_plain_text_source_stream(
            path, ["확인"], relative_path="memo.txt", limit=5, context=10, byte_offset=3, max_search_bytes=400
        )[0]
        self.assertGreater(len(found), 0)
        self.assertIn("확인", json.dumps(found[0], ensure_ascii=False))


class EmailViewerTests(ApiCase):
    def messages(self, path: Path) -> list[dict]:
        return self.read("source-preview", path=str(path))["email"]["messages"]

    def test_unencoded_korean_mail_is_readable(self) -> None:
        raw = self.root / "raw.eml"
        raw.write_bytes("From: 홍길동 <a@b>\r\nSubject: 견적서\r\nContent-Type: text/plain; charset=x-unknown\r\n\r\n본문 한글".encode("euc-kr"))
        self.import_run()
        (message,) = self.messages(raw)
        self.assertEqual(message["subject"], "견적서")
        self.assertIn("홍길동", message["from"])
        self.assertIn("본문 한글", message["body_preview"])

    def test_a_malformed_header_does_not_block_the_mail(self) -> None:
        path = self.root / "bad.eml"
        self.import_run()
        for header in (b'To: "', b"From: =?utf-8?q?=41?= <", b"To: a@b, <", b"From: <@", b'From: "a" <a@[', b"Message-ID: <"):
            with self.subTest(header):
                path.write_bytes(header + b"\nSubject: s\n\nbody text")
                (message,) = self.messages(path)
                self.assertIn("body text", message["body_preview"])

    def test_a_cut_attachment_gets_no_hash(self) -> None:
        path = self.root / "big.eml"
        path.write_bytes(attachment_mail(1, os.urandom(6_000_000)))
        self.import_run()
        attachment = self.messages(path)[0]["attachments"][0]
        self.assertEqual((attachment["sha256"], attachment["truncated"], attachment["exportable"]), ("", True, False))
        refused = self.get("source-email-attachment", path=str(path))
        self.assertEqual(refused.status_code, 422, refused.text)
        self.assertIn("잘렸습니다", refused.text)

    def test_attachments_past_the_previewed_messages_open(self) -> None:
        path = self.root / "many.mbox"
        path.write_bytes(b"".join(MBOX_SEPARATOR + attachment_mail(i, b"x%d" % i) + b"\n" for i in range(1, 31)))
        self.import_run()
        package = self.read("source-email-attachment", path=str(path), message_index=25)
        self.assertEqual((package["filename"], package["hashes"]["sha256"]), ("f25.bin", hashlib.sha256(b"x25").hexdigest()))
        self.assertEqual(self.get("source-email-attachment", path=str(path), message_index=31).status_code, 404)


@unittest.skipUnless(hasattr(os, "symlink") and os.name != "nt", "symbolic links need no privilege here")
class SidecarLinkTests(ApiCase):
    def setUp(self) -> None:
        super().setUp()
        self.secret = self.temp / "secret.txt"
        self.secret.write_text(SECRET, encoding="utf-8")

    def test_linked_sidecars_do_not_show_files_outside_the_evidence(self) -> None:
        video = self.root / "v.mp4"
        video.write_bytes(b"\0\0\0\x18ftypmp42" + b"\0" * 100)
        photo = self.root / "photo.png"
        Image.new("RGB", (8, 8)).save(photo)
        for name in ("v.srt", "photo.ocr.txt", "photo.txt", "photo.png.ocr.txt", "photo.png.ko.txt"):
            (self.root / name).symlink_to(self.secret)
        self.import_run()
        for path in (video, photo):
            for route in ("source-preview", "source-ocr-translation", "source-ocr-queue"):
                with self.subTest(path=path.name, route=route):
                    self.assertNotIn(SECRET, self.get(route, path=str(path)).text)
        with self.subTest("collectors"):
            self.assertEqual((media.find_transcript_sidecars(video), media.load_ocr_sidecar(photo)), ([], {}))
        with self.subTest("refused links are named"):
            self.assertEqual(self.read("source-preview", path=str(video))["media"]["refused_sidecar_links"], ["v.srt"])
            self.assertIn("photo.ocr.txt", self.read("source-preview", path=str(photo))["image"]["refused_sidecar_links"])

    def test_a_korean_transcript_is_readable_and_its_cut_is_stated(self) -> None:
        video = self.root / "k.mp4"
        video.write_bytes(b"\0" * 50)
        cues = "".join(f"{i}\n00:00:{i:02d},000 --> 00:00:{i + 1:02d},000\n안녕 {i}\n\n" for i in range(1, 41))
        (self.root / "k.srt").write_bytes(cues.encode("cp949"))
        self.import_run()
        (sidecar,) = self.read("source-preview", path=str(video))["media"]["transcript_sidecars"]
        self.assertEqual(sidecar["cues"][0]["text"], "안녕 1")
        self.assertLess(sidecar["cue_count"], 40)
        self.assertEqual((sidecar["cue_total"], sidecar["truncated"]), (40, True))

    def test_the_ocr_queue_reads_only_files_of_its_folder(self) -> None:
        Image.new("RGB", (8, 8)).save(self.temp / "outside.png")
        (self.root / "linked.png").symlink_to(self.temp / "outside.png")
        photo = self.root / "photo.png"
        Image.new("RGB", (8, 8)).save(photo)
        (self.root / "photo.png.ocr.txt").symlink_to(self.secret)
        queue = build_ocr_queue(self.root)
        self.assertNotIn(SECRET, json.dumps(queue, ensure_ascii=False))
        self.assertNotIn("linked.png", json.dumps(queue, ensure_ascii=False))

    def test_the_gallery_reads_only_images_of_its_folder(self) -> None:
        Image.new("RGB", (8, 8)).save(self.temp / "outside.png")
        (self.root / "linked.png").symlink_to(self.temp / "outside.png")
        photo = self.root / "photo.png"
        Image.new("RGB", (8, 8)).save(photo)
        self.import_run()
        self.assertEqual([item["name"] for item in self.read("source-image-gallery", path=str(photo))["items"]], ["photo.png"])


class SourceNameTests(ApiCase):
    @unittest.skipIf(os.name == "nt", "Windows drops trailing spaces from names")
    def test_a_name_with_a_trailing_space_opens_its_own_file(self) -> None:
        (self.root / "memo.txt").write_text("plain", encoding="utf-8")
        (self.root / "memo.txt ").write_text("trailing", encoding="utf-8")
        self.import_run()
        self.assertEqual(self.get("source-file", path=f"{self.root}/memo.txt ").text, "trailing")
        self.assertEqual(self.get("source-file", path=f"{self.root}/memo.txt").text, "plain")

    def test_names_no_file_can_have_are_refusals(self) -> None:
        (self.root / "~WRL0001.tmp").write_text("word temporary", encoding="utf-8")
        self.import_run()
        self.assertEqual(self.get("source-file", path="~WRL0001.tmp").text, "word temporary")
        for name in ("a\0b", "~no-such-user/x", "~", "n" * 5000, str(self.root / ("n" * 300))):
            for route in ("source-preview", "source-file", "source-hex-range"):
                with self.subTest(route=route, name=name[:20]):
                    self.assertIn(self.get(route, path=name).status_code, (400, 403, 404, 422))


class OcrReuseTests(ApiCase):
    def test_results_are_reused_for_the_same_languages_and_every_image_is_reached(self) -> None:
        images = []
        for index in range(4):
            path = self.root / f"p{index}.png"
            Image.new("RGB", (8, 8), (index * 40, 0, 0)).save(path)
            images.append({"path": str(path), "artifact_type": "media-image", "details": {}})
        self.import_run({"artifacts_media-image": {"artifacts": images}})
        calls: list[str] = []

        def image_to_data(_image, lang=None, **_options):
            calls.append(lang)
            return {"text": ["t"], "conf": ["80"], "block_num": [1], "par_num": [1], "line_num": [1]}

        engine = (
            SimpleNamespace(imread=lambda *_: object(), imdecode=lambda *_: object(), IMREAD_COLOR=1),
            SimpleNamespace(Output=SimpleNamespace(DICT="d"), image_to_data=image_to_data),
        )
        with (
            mock.patch.object(analysis_kinds, "OCR_ENGINE_LOADER", lambda: engine),
            mock.patch("rapidtriage.core.image_io.imread_unicode_safe", lambda *_: object()),
        ):
            first = self.analyse("ocr-batch", {"max_items": 3, "languages": ["eng"]})["summary"]
            read_first = len(calls)
            second = self.analyse("ocr-batch", {"max_items": 3, "languages": ["eng"]})["summary"]
            read_second = len(calls)
            korean = self.analyse("ocr-batch", {"max_items": 4, "languages": ["kor", "eng"]})["summary"]
        self.assertEqual((read_first, read_second, len(calls)), (3, 4, 8))
        self.assertTrue(first["max_items_reached"])
        self.assertIn("남은 이미지", first["limitation"])
        self.assertEqual((second["max_items_reached"], second["reused_count"]), (False, 3))
        self.assertEqual(korean["reused_count"], 0)


class ArchiveViewerTests(ApiCase):
    def patched(self, path: Path, edits: dict[int, bytes]) -> None:
        data = bytearray(path.read_bytes())
        for offset, replacement in edits.items():
            data[offset : offset + len(replacement)] = replacement
        path.write_bytes(data)

    def test_member_names_are_read_and_found_as_written(self) -> None:
        path = self.root / "names.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(unicodedata.normalize("NFD", "사진.txt"), "mac")
            archive.writestr("12345678.txt", "korean windows")
            info = zipfile.ZipInfo("dir/a.txt")
            info.filename = "dir\\a.txt"
            archive.writestr(info, "old .NET writer")
        path.write_bytes(path.read_bytes().replace(b"12345678.txt", "견적서안".encode("cp949") + b".txt"))
        self.import_run()
        with self.subTest("decomposed name"):
            self.assertEqual(self.read("source-archive-entries", path=str(path), name_contains="사진")["total"], 1)
        with self.subTest("CP949 name in the list"):
            entries = self.read("source-archive-entries", path=str(path))["entries"]
            self.assertIn("견적서안.txt", [entry["name"] for entry in entries])
        for name, text in (("견적서안.txt", "korean windows"), ("dir/a.txt", "old .NET writer")):
            with self.subTest(name):
                self.assertEqual(self.get("source-file", path=f"{path}::{name}").text, text)

    def test_a_damaged_or_unsupported_member_is_a_stated_refusal(self) -> None:
        damaged = self.root / "damaged.zip"
        with zipfile.ZipFile(damaged, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("a.txt", "hello " * 100)
        self.patched(damaged, {damaged.read_bytes().find(b"a.txt") + 5: b"\xff" * 6})
        deflate64 = self.root / "deflate64.zip"
        with zipfile.ZipFile(deflate64, "w") as archive:
            archive.writestr("a.txt", "hi")
        central = deflate64.read_bytes().find(b"PK\x01\x02")
        self.patched(deflate64, {8: b"\x09", central + 10: b"\x09"})
        self.import_run()
        for path in (damaged, deflate64):
            for route in ("source-file", "source-text", "source-preview", "source-hex-range"):
                with self.subTest(path=path.name, route=route):
                    self.assertIn(self.get(route, path=f"{path}::a.txt").status_code, (400, 422))
        (entry,) = self.read("source-archive-entries", path=str(deflate64))["entries"]
        self.assertFalse(entry["openable"])

    def test_member_times_claim_no_zone(self) -> None:
        path = self.root / "time.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(zipfile.ZipInfo("a.txt", (2026, 1, 3, 10, 5, 34)), "hi")
        self.import_run()
        (entry,) = self.read("source-archive-entries", path=str(path))["entries"]
        self.assertEqual(entry["modified_at"], "2026-01-03T10:05:34")


class XmlEncodingTests(ApiCase):
    def test_xml_in_a_multibyte_encoding_is_parsed(self) -> None:
        for label, codec, text in (("euc-kr", "cp949", "홍길동 똠"), ("Shift_JIS", "cp932", "日本語"), ("UTF-16", "utf-16", "홍길동")):
            with self.subTest(label):
                data = f'<?xml version="1.0" encoding="{label}"?><a>{text}</a>'.encode(codec)
                self.assertEqual(safe_xml_fromstring(data).text, text)

    def test_the_xml_preview_opens_a_korean_file(self) -> None:
        path = self.root / "korean.xml"
        path.write_bytes('<?xml version="1.0" encoding="euc-kr"?><a>홍길동</a>'.encode("cp949"))
        self.import_run()
        preview = self.read("source-preview", path=str(path))
        self.assertIn("홍길동", json.dumps(preview["xml"]["nodes"], ensure_ascii=False))


class GalleryTests(ApiCase):
    def test_images_after_the_first_two_hundred_are_listed(self) -> None:
        seed = self.root / "img000.png"
        Image.new("RGB", (2, 2)).save(seed)
        for index in range(1, 230):
            (self.root / f"img{index:03d}.png").write_bytes(seed.read_bytes())
        self.import_run()
        page = self.read("source-image-gallery", path=str(seed), offset=210, limit=50)
        self.assertEqual(page["total"], 230)
        self.assertEqual([item["name"] for item in page["items"]], [f"img{i}.png" for i in range(210, 230)])


class AnalysisCoverageTests(ApiCase):
    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "needs a folder this user cannot read")
    def test_carving_names_what_it_did_not_read(self) -> None:
        (self.root / "large.bin").write_bytes(b"\0" * 500)
        (self.root / "pagefile.sys").write_bytes(b"\0" * 500)
        locked = self.root / "locked"
        locked.mkdir()
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o755)
        self.import_run()
        carved = self.analyse("carve", {"max_scan_bytes": 60})["summary"]
        self.assertEqual((carved["byte_capped_source_count"], carved["unreadable_path_count"]), (2, 1))
        self.assertIn("앞부분만", carved["limitation"])
        urls = self.analyse("url-carve", {})["summary"]
        self.assertEqual((urls["byte_capped_source_count"], urls["unreadable_path_count"]), (0, 1))

    def test_a_missing_output_is_an_unread_source_of_the_rules(self) -> None:
        self.import_run({"artifacts_browser": {"artifacts": []}, "artifacts_windows-registry": {"artifacts": []}})
        self.output("artifacts_browser").unlink()
        for kind in ("triage-flags", "derived"):
            with self.subTest(kind):
                state = self.analyse(kind, {})
                self.assertIn("browser", json.dumps(state["summary"], ensure_ascii=False))
                self.assertNotEqual(state["summary"].get("status"), "completed")

    def test_a_lone_surrogate_in_a_value_does_not_fail_an_analysis(self) -> None:
        folder = self.root / "volatility"
        folder.mkdir()
        rows = {"rows": [{"PID": 1, "CommandLine": "cut \ud83d"}, {"PID": 2, "CommandLine": "whole"}]}
        (folder / "windows.pslist.json").write_text(json.dumps(rows), encoding="utf-8")
        self.import_run()
        state = self.analyse("memory-import", {"volatility_output_dir": str(folder)})
        self.assertEqual((state["status"], state["row_count"]), ("completed", 2), state.get("error"))


class EvidenceHashTests(ApiCase):
    def test_an_image_that_cannot_be_decoded_is_not_a_normal_hash(self) -> None:
        image = self.root / "broken.E01"
        image.write_bytes(b"not an ewf file")
        workspace = CaseWorkspace(self.store)
        recorded: dict[str, object] = {}
        workspace._intake = SimpleNamespace(set_evidence_hash=lambda _id, **fields: recorded.update(fields))
        payload = {
            "digests": {"sha256": "c" * 64},
            "source": {"supported_e01_extension": True},
            "media": {"available": False, "reason": "bad section"},
        }
        with (
            mock.patch("rapidtriage.api.app.case_workspace.run_e01_streaming_hash", return_value=payload),
            mock.patch.object(workspace, "hash_dir", return_value=self.temp),
        ):
            workspace._hash_worker("case", "EVID-1", image, "")
        self.assertIn("복호화할 수 없어", recorded["message"])
        self.assertIn("bad section", recorded["message"])


class OddInputTests(ApiCase):
    ROWS: ClassVar = {"artifacts": [{"path": "/a", "artifact_type": "t", "details": {"timestamp": "2026-01-01T00:00:00Z"}}]}

    def test_odd_numbers_are_refusals(self) -> None:
        self.import_run({"artifacts_browser": self.ROWS, "files": {"candidates": [], "inventory": []}})
        for path, params in (
            ("flags/row", {"kind": "browser", "record_index": "²"}),
            ("artifacts", {"path_contains": "a", "after": "browser:²:0"}),
            ("artifacts", {"path_contains": "a", "after": f"browser:{FAR}:0"}),
            ("derived/urls", {"limit": "²"}),
        ):
            with self.subTest(path=path, params=params):
                answer = self.get(path, **params)
                self.assertIn(answer.status_code, (400, 422), answer.text)

    def test_an_odd_row_locator_is_a_refusal(self) -> None:
        image = {"path": "/a.png", "artifact_type": "media-image", "details": {}}
        self.import_run({"artifacts_media-image": {"artifacts": [image]}})
        options = {"target": {"locators": ["/artifacts/²"]}}
        answer = self.client.post(f"/api/runs/{self.run_id}/analyses", json={"kind": "ocr-batch", "options": options})
        self.assertEqual(answer.status_code, 400, answer.text)

    def test_a_superscript_digit_is_no_byte_count(self) -> None:
        with self.subTest("limit setting"), mock.patch.dict(os.environ, {"RAPIDTRIAGE_MAX_BODY_BYTES": "²"}):
            self.assertEqual(max_body_bytes(), DEFAULT_MAX_BODY_BYTES)
        for path in ("/api/hash-sets", "/api/telemetry/events"):
            with self.subTest(path):
                self.assertLess(self.status_of_raw_length(path, b"\xb2"), 500)

    def status_of_raw_length(self, path: str, length: bytes) -> int:
        """Status of a POST whose Content-Length header is ``length`` (test clients send only valid ones)."""
        headers = [(b"host", b"testserver"), (b"content-type", b"text/plain"), (b"x-rapidtriage-token", TOKEN.encode()), (b"content-length", length)]
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http", "path": path,
            "raw_path": path.encode(), "query_string": b"name=x", "root_path": "", "headers": headers,
            "client": ("testclient", 1), "server": ("testserver", 80),
        }
        bodies = [{"type": "http.request", "body": b"x", "more_body": False}]
        sent: list[dict] = []

        async def receive() -> dict:
            return bodies.pop() if bodies else {"type": "http.disconnect"}

        async def send(message: dict) -> None:
            sent.append(message)

        try:
            asyncio.run(self.client.app(scope, receive, send))
        except ValueError:
            return 500
        return sent[0]["status"]

    def test_a_text_cut_inside_an_emoji_opens(self) -> None:
        (self.root / "cut.json").write_text('{"m": "hi \\ud83d"}', encoding="utf-8")
        with zipfile.ZipFile(self.root / "w.zip", "w") as archive:
            archive.writestr("cut.json", '{"m": "hi \\ud83d"}')
        self.import_run()
        for path in (self.root / "cut.json", f"{self.root / 'w.zip'}::cut.json"):
            with self.subTest(str(path)):
                self.assertIn("hi", self.read("source-preview", path=str(path))["text"])

    def test_browsing_a_name_no_folder_can_have_is_a_refusal(self) -> None:
        for path in ("a\0b", "~no-such-user/x", "n" * 5000):
            with self.subTest(path[:20]):
                answer = self.client.get("/api/browse", params={"path": path})
                self.assertIn(answer.status_code, (400, 403, 404, 422), answer.text)

    def test_a_crash_report_can_name_a_lone_surrogate_and_a_damaged_one_is_skipped(self) -> None:
        folder = self.temp / "crash"
        written = write_crash_report(RuntimeError("C:\\cut \ud83d"), output_dir=folder)
        (folder / "crash-20260101T000000Z-00000000.json").write_bytes(b"\xff\xfe")
        (folder / "crash-20260101T000000Z-00000001.json").write_text("[1]", encoding="utf-8")
        listed = list_crash_reports(output_dir=folder)["reports"]
        self.assertEqual([item["crash_id"] for item in listed], [written["crash_id"]])
        self.assertIn("\ud83d", read_crash_report(written["crash_id"], output_dir=folder)["payload"]["exception"]["message"])

    def test_a_readiness_file_in_another_encoding_is_a_refusal(self) -> None:
        package = self.root / "package.json"
        package.write_bytes('{"이름": 1}'.encode("cp949"))
        self.import_run()
        answer = self.client.get("/api/commercial-readiness", params={"validation_package": str(package)})
        self.assertIn(answer.status_code, (400, 403), answer.text)

    def test_ntfs_names_with_a_lone_surrogate_still_join(self) -> None:
        self.assertIsInstance(files_ntfs._hash_key("c:\\cut \ud83d"), int)


class TreeAndProblemTests(ApiCase):
    def add_job(self, status: str) -> str:
        out = self.temp / f"job-{status}"
        out.mkdir()
        job = RunJob(run_id=f"job-{status}", request=RunRequest(root=str(self.root), mode="fraud", output_dir=str(out)), status=status)
        self.store._jobs[job.run_id] = job
        return job.run_id

    def test_a_run_stopped_before_its_plan_still_has_a_tree(self) -> None:
        for status in ("cancelled", "interrupted"):
            with self.subTest(status):
                self.run_id = self.add_job(status)
                self.assertTrue(self.read("tree")["nodes"])

    def test_an_interrupted_run_lists_a_problem(self) -> None:
        self.run_id = self.add_job("interrupted")
        self.assertEqual([group["reason_id"] for group in self.read("problems")["groups"]], ["run-interrupted"])

    def problem_ids(self) -> list[str]:
        return [group["reason_id"] for group in self.read("problems")["groups"]]

    def test_unreadable_outputs_are_problems_and_not_a_clean_run(self) -> None:
        records = {"records_path": str(self.temp / "gone.jsonl"), "record_count": 3, "parser_errors": [], "artifacts": []}
        whole = json.dumps({"parser_errors": [], "artifacts": [], "tail": "x" * 50})
        cases = {
            "missing": None, "cut": '{"a', "cut-tail": whole[:-20], "not-an-object": "[1]", "no-records": json.dumps(records),
        }
        for name, content in cases.items():
            with self.subTest(name):
                self.import_run({"artifacts_browser": {"parser_errors": [], "artifacts": []}}, name=name)
                self.assertEqual(self.problem_ids(), [])
                if content is None:
                    self.output("artifacts_browser").unlink()
                else:
                    self.output("artifacts_browser").write_text(content, encoding="utf-8")
                self.assertEqual(self.problem_ids(), ["output-unreadable"])
                self.assertEqual(self.read("problems")["unanalyzed"]["total"], 1)
                self.assertNotIn("정상", [line["severity"] for line in self.read("briefing")["lines"]])
                self.assertEqual(self.get("tree").status_code, 200)

    def test_a_missing_output_is_a_problem_even_when_its_step_recorded_no_error(self) -> None:
        self.import_run(
            {"artifacts_browser": {"parser_errors": [], "artifacts": []}},
            steps=[{"name": "artifacts-browser", "status": "completed", "parser_error_count": 0}],
        )
        self.output("artifacts_browser").unlink()
        self.assertEqual(self.problem_ids(), ["output-unreadable"])

    def test_the_briefing_of_an_unfinished_run_says_so(self) -> None:
        for status in ("cancelled", "interrupted", "failed"):
            with self.subTest(status):
                self.import_run(name=status)
                self.store._jobs[self.run_id].status = status
                texts = [line["text"] for line in self.read("briefing")["lines"]]
                self.assertTrue(any("일부만" in text for text in texts), texts)
        self.import_run(name="partial", plan={"outcome": "partial"})
        self.assertTrue(any("일부만" in line["text"] for line in self.read("briefing")["lines"]))

    def test_a_failed_step_is_counted_as_an_error(self) -> None:
        self.import_run(processing={"warnings": [{"step": "files", "level": "failed", "message": "단계 실패"}]})
        self.assertEqual(self.read("problems")["by_level"], {"error": 1})
        self.assertIn("처리 오류 1건", [line["text"] for line in self.read("briefing")["lines"]])


class JoinedViewTests(ApiCase):
    INSTALLED: ClassVar = {
        "artifacts": [
            {
                "artifact_type": "registry-install-state",
                "path": "SOFTWARE",
                "details": {"display_name": "AnyDesk", "install_location": "C:\\AnyDesk\\AnyDesk.exe"},
            }
        ]
    }
    VIEWS = ("installed-programs", "installed-programs/rows", "user-activity", "user-activity/rows")

    def test_an_output_that_cannot_be_read_is_named_not_counted_as_empty(self) -> None:
        for name, content in (("missing", None), ("cut", '{"a'), ("no-records", json.dumps({"records_path": "/gone.jsonl"}))):
            with self.subTest(name):
                self.import_run({"artifacts_windows-registry": self.INSTALLED}, name=name)
                for view in self.VIEWS:
                    self.assertEqual(self.read(view)["unreadable_outputs"], [])
                self.assertEqual(self.read("installed-programs")["total"], 1)
                if content is None:
                    self.output("artifacts_windows-registry").unlink()
                else:
                    self.output("artifacts_windows-registry").write_text(content, encoding="utf-8")
                for view in self.VIEWS:
                    unread = self.read(view)["unreadable_outputs"]
                    self.assertEqual([item["kind"] for item in unread], ["windows-registry"], view)
                self.assertEqual(self.get("tree").status_code, 200)

    def test_a_run_whose_indicators_were_not_read_is_not_a_run_without_them(self) -> None:
        indicators = {"indicators": [{"type": "ip", "value": "1.1.1.1", "count": 1}]}
        read = self.import_run({"indicators": indicators}, name="read")
        none = self.import_run(name="none")
        cut = self.import_run({"indicators": indicators}, name="cut")
        self.output("indicators").write_text('{"indicators": [', encoding="utf-8")
        gone = self.import_run({"indicators": indicators}, name="gone")
        self.output("indicators").unlink()
        answer = self.client.get("/api/ioc/cross-device")
        self.assertEqual(answer.status_code, 200, answer.text)
        reasons = {device["run_id"]: device["unread_reason"] for device in answer.json()["devices"]}
        self.assertIsNone(reasons[read])
        for run_id in (none, cut, gone):
            self.assertTrue(reasons[run_id])
        self.assertEqual(answer.json()["summary"]["unread_run_count"], 3)


class ExplorerNameTests(ApiCase):
    def test_a_registry_key_with_a_trailing_space_is_its_own_key(self) -> None:
        def node(key: str, depth: int) -> dict[str, object]:
            return {
                "artifact_type": "registry-key-tree-node",
                "path": str(self.root / "SOFTWARE"),
                "details": {"key_path": key, "key_depth": depth, "is_root_key": depth == 0, "name": key.rsplit("\\", 1)[-1], "subkey_count": 0, "value_count": depth},
            }

        rows = [node("HKLM\\SOFTWARE", 0), node("HKLM\\SOFTWARE\\Run", 1), node("HKLM\\SOFTWARE\\Run ", 1)]
        self.import_run({"artifacts_windows-registry": {"artifacts": rows}})
        (hive,) = self.read("registry-tree")["hives"]
        names = [child["name"] for child in self.read("registry-tree", hive=hive["id"])["children"]]
        self.assertEqual(sorted(names), ["Run", "Run "])
        for name in names:
            with self.subTest(name):
                self.assertEqual(self.read("registry-tree", hive=hive["id"], key=f"HKLM\\SOFTWARE\\{name}")["key"]["name"], name)

    def test_a_folder_name_with_outer_spaces_opens(self) -> None:
        files = [
            {"path": str(self.root / folder / "a.txt"), "relative_path": f"{folder}/a.txt", "name": "a.txt", "size": 1, "categories": ["documents"]}
            for folder in (" 자료", "자료 ")
        ]
        self.import_run({"files": {"root": str(self.root), "candidates": files, "inventory": []}})
        for folder in (" 자료", "자료 "):
            with self.subTest(folder):
                answer = self.get("fs-tree", path=folder)
                self.assertEqual(answer.status_code, 200, answer.text)


class TimelineSelectionTests(ApiCase):
    EVENTS: ClassVar = [
        {"timestamp": "2026-01-02T00:00:00+00:00", "source": "files", "event_type": "x", "summary": "utc", "path": "C:\\a"},
        {"timestamp": "2026-01-02T00:01:00", "timezone": "local-unknown", "source": "exif", "event_type": "x", "summary": "wall clock", "path": "C:\\b"},
        {"timestamp": "2026-01-02T00:02:00", "source": "artifacts", "event_type": "x", "summary": "wall clock too", "path": "C:\\c", "details": {"timestamp_timezone": "local-unknown"}},
        {"timestamp": "2026-01-02T09:03:00+09:00", "timezone": "local-unknown", "source": "artifacts", "event_type": "x", "summary": unicodedata.normalize("NFD", "사진 열람"), "path": unicodedata.normalize("NFD", "C:\\사진.jpg")},
        {"timestamp": "2026-01-02", "timezone": "local-unknown", "source": "artifacts", "event_type": "x", "summary": "date alone", "path": "C:\\d"},
    ]

    def setUp(self) -> None:
        super().setUp()
        self.import_run({"timeline": {"events": self.EVENTS}})

    def analyse_selection(self, selection: dict[str, object]):
        return self.client.post(f"/api/runs/{self.run_id}/actions/select", json={"selection": selection})

    def row(self, index: int) -> dict[str, str]:
        return {"collection": "timeline", "kind": "", "locator": f"/events/{index}"}

    def test_the_histogram_counts_unknown_zones_as_the_grid_does(self) -> None:
        window = {"from": "2026-01-02T00:00:00Z", "to": "2026-01-02T23:59:59Z"}
        grid = self.read("timeline", **window)
        histogram = self.read("timeline-histogram", **window)
        self.assertEqual(histogram["matched_events"], grid["pagination"]["total"])
        self.assertEqual(self.read("timeline-histogram")["unconfirmed_events"], 3)
        for index, unconfirmed in enumerate((0, 1, 1, 0, 1)):
            with self.subTest(index):
                self.import_run({"timeline": {"events": [self.EVENTS[index]]}}, name=f"one-{index}")
                histogram = self.read("timeline-histogram")
                self.assertEqual((histogram["unconfirmed_events"], histogram["parsed_events"]), (unconfirmed, 1 - unconfirmed))

    def test_a_time_window_around_an_unknown_zone_is_refused(self) -> None:
        for index in (1, 2, 4):
            with self.subTest(index):
                related = {"related": {"relation": "time_window", "anchor": self.row(index), "window_s": 300}}
                answer = self.analyse_selection(related)
                self.assertEqual(answer.status_code, 422, answer.text)
                self.assertIn("시간대", answer.json()["detail"])
        self.assertEqual(self.analyse_selection({"related": {"relation": "time_window", "anchor": self.row(0)}}).status_code, 200)

    def test_decomposed_hangul_matches_composed_text(self) -> None:
        typed = unicodedata.normalize("NFC", "사진")
        for selection in ({"timeline": {"contains": typed}}, {"related": {"relation": "same_name", "path": f"D:\\{typed}.jpg"}}):
            with self.subTest(str(selection)):
                answer = self.analyse_selection(selection)
                self.assertEqual(answer.status_code, 200, answer.text)
                self.assertEqual(answer.json()["total"], 1)

    def test_a_repeated_row_is_counted_once_and_unknown_zones_do_not_bound_the_range(self) -> None:
        answer = self.analyse_selection({"rows": [self.row(0), self.row(0), self.row(1)]}).json()
        self.assertEqual((answer["total"], answer["zone_undetermined_rows"]), (2, 1))
        self.assertEqual(answer["time_range"]["last"], "2026-01-02T00:00:00+00:00")


class DerivedValueTests(ApiCase):
    def derive(self, target_path: str) -> None:
        row = {"artifact_type": "browser-download", "path": "History", "details": {"target_path": target_path}}
        self.import_run({"artifacts_browser": {"artifacts": [row]}})
        self.assertEqual(self.analyse("derived", {})["status"], "completed")

    def test_a_decomposed_value_and_decomposed_text_find_each_other(self) -> None:
        # WHY: a file URL stores a name percent-encoded, so evidence of decomposed Hangul is only in the normalised value.
        self.derive("file:///Users/kim/" + quote(unicodedata.normalize("NFD", "사진.jpg")))
        for form in ("NFC", "NFD"):
            with self.subTest(form):
                self.assertEqual(self.read("derived/paths", q=unicodedata.normalize(form, "사진"))["matched"], 1)

    def test_a_value_with_an_outer_space_opens_its_rows(self) -> None:
        self.derive("file:///C:/Users/kim/memo%20")
        (row,) = self.read("derived/paths")["rows"]
        self.assertTrue(row["normalized"].endswith(" "))
        for view in ("rows", "graph"):
            with self.subTest(view):
                answer = self.get(f"derived/paths/{view}", value=row["normalized"])
                self.assertEqual(answer.status_code, 200, answer.text)


if __name__ == "__main__":
    unittest.main()
