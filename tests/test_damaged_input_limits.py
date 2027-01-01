"""One damaged or hand-made value of the evidence neither stops a reader nor takes its time, and a resumed run is indexed with its own text."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from contextlib import closing
from email.message import EmailMessage
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.cloud.mail import extract_email_text_body
from rapidtriage.artifacts.email_pst import collect_outlook_container
from rapidtriage.artifacts.linux import MAX_SUDO_READINGS, sudo_event
from rapidtriage.core.pst.items import html_text
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.search_index.build_inputs import DocumentBodies
from tests.msg_builder import msg_file
from tests.pst_builder import BINARY, INT32, STRING, Item, PstBuilder, mail
from tests.test_pdf_cid_fonts import extract
from tests.test_pdf_text_decoding import pdf, stream


def seconds(call, *arguments) -> float:
    start = time.process_time()
    call(*arguments)
    return time.process_time() - start


class LimitTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()

    def test_a_sudo_line_with_very_many_readings(self) -> None:
        count = 4_000
        line = "kim : TTY=pts/0 ; PWD=/" + " ; USER=a ; ENV=" * count + " ; COMMAND=" * count + "x"
        self.assertLess(seconds(sudo_event, line), 5)
        event = sudo_event(line)
        self.assertTrue(event["sudo_fields_ambiguous"])
        self.assertEqual((event["run_as"], event["cwd"], event["sudo_reading_count"]), ("a", "", count))
        self.assertEqual(len(event["cwd_candidates"]), MAX_SUDO_READINGS)

    def test_a_damaged_address_loses_no_other_mail(self) -> None:
        for local in ("(" * 1_700, "(" * 200, '"' * 50_000):
            with self.subTest(local=local[:1], length=len(local)):
                builder = PstBuilder()
                inbox = builder.folder("Inbox")
                builder.message(inbox, mail("one"))
                builder.message(inbox, mail("two", props={(0x0C1F, STRING): local + "@example.test", (0x0C1E, STRING): "SMTP"}))
                builder.message(inbox, mail("three"))
                path = self.root / "a.pst"
                path.write_bytes(builder.build())
                rows = [row.details for row in collect_outlook_container(path, environ={}) if row.artifact_type == "email-message"]
                self.assertEqual([row["subject"] for row in rows], ["one", "two", "three"])

    def test_html_tags_without_an_end(self) -> None:
        self.assertLess(seconds(html_text, "<br " * 50_000), 5)
        self.assertEqual(html_text("a<br>b <br "), "a\nb <br")

    def test_body_of_a_mail_nested_deeply(self) -> None:
        part = EmailMessage()
        part.set_content("needle")
        for _ in range(400):
            outer = EmailMessage()
            outer["Content-Type"] = "multipart/mixed"
            outer.set_payload([part])
            part = outer
        self.assertEqual(extract_email_text_body(part).strip(), "needle")

    def test_form_text_survives_lost_page_content(self) -> None:
        form = stream(b"BT (FORM) Tj ET", b"/Type /XObject /Subtype /Form")
        page = b"<< /Type /Page /Contents 4 0 R /Resources << /XObject << /Fm0 6 0 R >> >> >>"
        contents = {
            "missing": {},
            "damaged": {4: b"<< /Filter /FlateDecode /Length 5 >>\nstream\nabcde\nendstream"},
            "not drawn": {4: stream(b"BT (READ) Tj ET")},
        }
        for name, content in contents.items():
            with self.subTest(name):
                result = extract(pdf({3: page, 6: form, **content}))
                self.assertEqual(result.text.splitlines()[-1], "FORM")
                self.assertIn("본문 뒤에 따로 실음", result.reason)
                self.assertNotIn("OCR", result.reason)
        self.assertIn("객체 4", extract(pdf({3: page, 6: form})).reason)

    def test_the_index_takes_the_text_of_the_resumed_run(self) -> None:
        evidence, output = self.root / "evidence", self.root / "out"
        evidence.mkdir()
        item = Item({**mail("html mail").props, (0x1013, BINARY): "<p>겨울<b>바다</b>회의</p>".encode(), (0x3FDE, INT32): 65001})
        builder = PstBuilder()
        builder.message(builder.folder("Inbox"), item)
        (evidence / "a.pst").write_bytes(builder.build())
        (evidence / "b.msg").write_bytes(msg_file(item))
        older = "shared-values-and-revision-fields-v2"
        with (
            mock.patch("rapidtriage.core.run.stage_reuse.OFFICE_SEARCH_TEXT_VERSION", older),
            mock.patch("rapidtriage.core.case_db.database.run_import.OFFICE_SEARCH_TEXT_VERSION", older),
            mock.patch("rapidtriage.core.pst.items.html_text", return_value="겨울 바다 회의"),
        ):
            run_triage_mode(evidence, mode="fraud", output_dir=output)
        run_triage_mode(evidence, mode="fraud", output_dir=output, resume=True)
        summary = json.loads((output / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
        docs = json.loads((output / "rapidtriage-docs.json").read_text(encoding="utf-8"))["candidates"]
        with closing(DocumentBodies(output / "rapidtriage-case.db", summary)) as bodies:
            found = {row["kind"]: bodies.get(index, row["path"]) for index, row in enumerate(docs)}
        self.assertEqual(sorted(found), ["msg", "pst"])
        for kind, body in found.items():
            with self.subTest(kind):
                self.assertIn("겨울바다회의", body[0])


if __name__ == "__main__":
    unittest.main()
