"""Ordinary evidence the January reader fixes lost, each beside the defect its fix was made for (``..._pair``)."""

from __future__ import annotations

import io
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path


class ReaderCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "evidence"
        self.root.mkdir()

    def write(self, name: str, data: str | bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())
        return path

    def reg(self, body: str) -> Path:
        return self.write("Windows Defender/export.reg", ("Windows Registry Editor Version 5.00\r\n\r\n" + body + "\r\n").encode("utf-16"))


class MessageTests(ReaderCase):
    def kakao(self, sql: str) -> list[str]:
        from rapidtriage.artifacts.kakaotalk_messages import (
            DatabaseResult,
            message_details,
            read_chat_messages,
        )

        path = self.root / "chatLogs_77.edb"
        with closing(sqlite3.connect(path)) as db:
            db.executescript(sql)
        rows, _ = read_chat_messages(path, remaining_rows=20)
        return [message_details(row, result=DatabaseResult(path, "t"), source_sha256="")["message_text"] for row in rows]

    LOG = "create table chatLogs(logId,chatId,authorId,type,message,sendAt);insert into chatLogs values(1,77,9,1,'hi',1750000000),(2,77,8,1,'yo',1750000001);"

    def test_friend_status_drafts_and_copies_are_no_chat_messages_pair(self) -> None:
        texts = self.kakao(
            "create table chatlogs(id,chat_id,sender,type,message,sent_at);create table messages(id,sender,type,message,sent_at);"
            "insert into messages values(3,'C',1,'coffee',1750000000);"
        )
        self.assertEqual(texts, ["coffee"])


class MailTests(ReaderCase):
    def pst(self, header: str = "", **props: object) -> dict[str, object]:
        from rapidtriage.artifacts.email_pst.native import message_fields
        from rapidtriage.core.pst.store import PstStore
        from tests.pst_builder import PLAIN, STRING, PstBuilder, mail

        builder = PstBuilder(crypt=PLAIN)
        values = {(0x007D, STRING): header, **({(0x5D01, STRING): props["smtp"]} if "smtp" in props else {})}
        builder.message(builder.folder("Inbox"), mail("Tea", props=values))
        data = builder.build()
        store = PstStore(io.BytesIO(data), len(data))
        self.item = store.item(next(iter(store.entries())).nid)
        return message_fields(self.item, [])

    def test_zoneless_date_header_does_not_replace_the_submit_time_pair(self) -> None:
        from rapidtriage.core.pst.mail import mail_headers

        self.pst("Date: Mon, 05 Jan 2026 00:00:00 +0000\r\n")
        self.assertEqual(mail_headers(self.item).date.isoformat(), "2026-01-05T00:00:00+00:00")

    def test_html_blocks_and_cells_separate_words_pair(self) -> None:
        from rapidtriage.core.pst.items import html_text

        self.assertEqual(html_text("<p>in<b>voice</b>42</p>"), "invoice42")


class PdfTests(ReaderCase):
    def pdf(self, body: str, *, font: str = "/WinAnsiEncoding", end: str = "\nendobj\n"):
        from rapidtriage.core.doc_text import extract_pdf_document_text

        def stream(text: str, meta: str = "") -> str:
            return f"<<{meta} /Length {len(text)}>>\nstream\n{text}\nendstream"

        drawn = " /XObject << /Fm 6 0 R >>" if " Do" in body else ""
        resources = f"<< /Font << /F 4 0 R >>{drawn} >>"
        objects = [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            f"<< /Type /Page /Parent 2 0 R /Resources {resources} /Contents 5 0 R >>",
            f"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding {font} >>",
            stream(body),
            stream("BT /F 12 Tf (stamp) Tj ET", " /Type /XObject /Subtype /Form /BBox [0 0 1 1] /Resources << /Font << /F 4 0 R >> >>"),
        ]
        data = "%PDF-1.4\n" + "".join(f"{number} 0 obj\n{item}{end}" for number, item in enumerate(objects, 1))
        return extract_pdf_document_text(self.write("a.pdf", (data + "trailer\n<< /Root 1 0 R >>\n%%EOF\n").encode("latin-1")))

    @staticmethod
    def text(value: str) -> str:
        return f"BT /F 12 Tf 20 600 Td ({value}) Tj ET"

    @staticmethod
    def differences(value: str) -> str:
        return f"<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [{value}] >>"

    def test_named_latin_glyphs_and_numbered_glyphs_keep_their_text(self) -> None:
        names = "128 /Euro 147 /quotedblleft /quotedblright 233 /eacute 252 /udieresis"
        result = self.pdf(self.text("caf\\351 \\223M\\374ller\\224 \\200 50"), font=self.differences(names))
        self.assertEqual(result.text.strip(), "café “Müller” € 50")
        self.assertEqual(self.pdf(self.text("ABC"), font=self.differences("65 /g1 /g2 /g3")).text.strip(), "ABC")

    def test_named_latin_glyphs_and_numbered_glyphs_keep_their_text_pair(self) -> None:
        self.assertEqual(self.pdf(self.text("ABC"), font=self.differences("65 /Z")).text.strip(), "ZBC")

    def test_object_number_right_behind_endobj(self) -> None:
        result = self.pdf(self.text("ABC"), end="\nendobj")
        self.assertEqual((result.status, result.text.strip()), ("ok", "ABC"))

    def test_object_number_right_behind_endobj_pair(self) -> None:
        self.assertEqual(self.pdf(self.text("Use endobj in PDF today")).text.strip(), "Use endobj in PDF today")

    def test_a_form_tiled_over_a_page_is_read_once_pair(self) -> None:
        self.assertEqual(self.pdf(self.text("ABC")).text.split(), ["ABC"])


if __name__ == "__main__":
    unittest.main()
