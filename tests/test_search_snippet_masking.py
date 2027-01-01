"""Secrets are masked in the snippets of a search in one source file, and only there: what is found stays the same."""

from __future__ import annotations

import json
import re
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import closing
from email.message import EmailMessage
from pathlib import Path

from rapidtriage.core import case
from rapidtriage.core.docs import extract_document_text
from rapidtriage.core.docs.redaction import (
    MASKED_CELL_SNIPPET,
    MASKED_HIT_SNIPPET,
    MaskedText,
    redact_document_text,
)
from rapidtriage.core.report_items import included_items
from rapidtriage.core.search import run_unified_search
from rapidtriage.core.source_reader import run_source_read
from rapidtriage.core.source_reader.search import (
    run_source_search,
    search_plain_text_source_stream,
)
from tests.test_source_text_redaction import KEY, MASKED, PEM, WINSCP_PASSWORD

HAS_FASTAPI = True
try:
    import fastapi  # noqa: F401
except ModuleNotFoundError as exc:
    if exc.name == "fastapi":
        HAS_FASTAPI = False
    else:
        raise

NOTES = f"복구 키 {KEY}\n복구 {PEM}\n끝 복구\n"
KEY_GROUPS = KEY.split("-")[1:6]
# WHY: evidence holds values that look like a secret and are none: a GUID, hashes, serial and phone numbers, eight groups
# that fail the BitLocker checksum, a public key and a certificate.
ORDINARY = "\n".join(
    (
        "표식 {3F2504E0-4F89-11D3-9A0C-0305E82C3301}",
        "표식 d41d8cd98f00b204e9800998ecf8427e",
        "표식 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "표식 S/N 123456-234567-345678",
        "표식 010-1234-5678 +82-2-123-4567",
        "표식 111112-222223-333334-444445-555556-666667-000001-123454",
        "표식 -----BEGIN PUBLIC KEY-----\nTUlJQklq\n-----END PUBLIC KEY-----",
        "표식 -----BEGIN CERTIFICATE-----\nTUlJRGR6\n-----END CERTIFICATE-----",
        "표식 password=plain",
    )
)


def shown_secrets(payload: object) -> list[str]:
    text = json.dumps(payload, ensure_ascii=False)
    return [secret for secret in (*KEY_GROUPS, "QUJD") if secret in text]


def found(matches: list[dict[str, object]]) -> list[tuple[object, object]]:
    return [(match["line"], match["offset"]) for match in matches]


class MaskingCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.summary = {"source": {"analysis_root": str(self.root)}}

    def write(self, name: str, data: bytes) -> Path:
        path = self.root / name
        path.write_bytes(data)
        return path

    def write_zip(self, **members: bytes) -> Path:
        path = self.root / "export.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in members.items():
                archive.writestr(f"inner/{name}.log", data)
        return path

    def write_database(self, value: str, name: str = "memo.sqlite") -> Path:
        path = self.root / name
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("CREATE TABLE memo (id INTEGER PRIMARY KEY, body TEXT)")
            connection.execute("INSERT INTO memo (body) VALUES (?)", (value,))
            connection.commit()
        return path


class CommandLineMaskingTests(MaskingCase):
    def test_source_read_masks_plain_text_and_zip_members(self) -> None:
        self.write("deploy.ps1", NOTES.encode())
        self.write_zip(notes=NOTES.encode())
        for path in ("deploy.ps1", "export.zip::inner/notes.log"):
            with self.subTest(path=path):
                payload = run_source_read(self.summary, path)
                self.assertEqual(payload["preview"]["preview_type"], "text")
                self.assertIn(MASKED, payload["preview"]["text"])
                self.assertTrue(payload["preview"]["redacted"])
                self.assertEqual(shown_secrets(payload), [])

    def test_source_search_masks_snippets_and_keeps_what_it_finds(self) -> None:
        self.write("notes.txt", NOTES.encode())
        self.write("old.txt", NOTES.encode("cp949"))
        self.write("mixed.log", NOTES.encode() + NOTES.encode("cp949"))
        self.write_zip(notes=NOTES.encode())
        places = [(1, 0), (2, NOTES.index("복구 -")), (5, NOTES.rindex("복구"))]
        for path in ("notes.txt", "old.txt", "mixed.log", "export.zip::inner/notes.log"):
            with self.subTest(path=path):
                payload = run_source_search(self.summary, path, ["복구"])
                self.assertEqual(found(payload["matches"])[:3], places)
                self.assertEqual(len(payload["matches"]), 6 if path == "mixed.log" else 3)
                self.assertEqual(shown_secrets(payload), [])
                self.assertIn(MASKED, payload["matches"][0]["snippet"])
                inside = run_source_search(self.summary, path, [KEY_GROUPS[1]])["matches"]
                self.assertEqual(inside[0]["offset"], NOTES.index(KEY_GROUPS[1]))
                self.assertEqual({match["snippet"] for match in inside}, {MASKED_HIT_SNIPPET})

    def test_a_window_that_cuts_a_secret_shows_no_part_of_it(self) -> None:
        for codec in ("utf-8", "utf-16-le"):
            bom = b"\xff\xfe" if codec == "utf-16-le" else b""
            path = self.write(f"{codec}.txt", bom + f"복구\n{KEY} 복구\n{PEM} 복구\n".encode(codec))
            for start in range(0, path.stat().st_size, 3):
                for length in (40, 75):
                    matches, _ = search_plain_text_source_stream(
                        path, ["복구"], relative_path=path.name, limit=10, context=120, byte_offset=start, max_search_bytes=length
                    )
                    shown = "".join(str(match["snippet"]) for match in matches)
                    with self.subTest(codec=codec, start=start, length=length):
                        self.assertIsNone(re.search(r"\d{3}|[QUJD]{3}", shown), shown)

    def test_sqlite_search_masks_the_value_and_keeps_its_place(self) -> None:
        self.write_database(NOTES)
        payload = run_source_search(self.summary, "memo.sqlite", ["복구"])
        self.assertEqual([match["offset"] for match in payload["matches"]], [0, NOTES.index("복구 -"), NOTES.rindex("복구")])
        self.assertEqual(shown_secrets(payload["matches"]), [])
        (inside,) = run_source_search(self.summary, "memo.sqlite", [KEY_GROUPS[1]])["matches"]
        self.assertEqual((inside["rowid"], inside["snippet"]), (1, MASKED_CELL_SNIPPET))
        row = run_source_read(self.summary, "memo.sqlite", sqlite_table="memo")["preview"]["rows"][0]
        self.assertIn(KEY, row["values"]["body"])

    def test_values_that_only_look_like_secrets_are_shown(self) -> None:
        self.write("notes.txt", ORDINARY.encode())
        self.write("deploy.ps1", ORDINARY.encode())
        self.write_zip(notes=ORDINARY.encode())
        self.write_database(ORDINARY)
        for path in ("deploy.ps1", "export.zip::inner/notes.log"):
            preview = run_source_read(self.summary, path)["preview"]
            self.assertEqual((preview["text"], "redacted" in preview), (ORDINARY, False))
        for path in ("notes.txt", "export.zip::inner/notes.log", "memo.sqlite"):
            with self.subTest(path=path):
                matches = run_source_search(self.summary, path, ["표식"], context=2000)["matches"]
                self.assertEqual({match["snippet"] for match in matches}, {ORDINARY.replace("\n", "\\n")})
                self.assertEqual(len(matches), 9)


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class ConsoleMaskingTests(MaskingCase):
    def test_zip_member_search_masks_snippets_and_keeps_what_it_finds(self) -> None:
        from rapidtriage.api.app.runops import build_archived_source_search

        archive = self.write_zip(notes=NOTES.encode())
        payload = build_archived_source_search(archive, "inner/notes.log", ["복구"])
        self.assertEqual(found(payload["matches"]), [(1, 0), (2, NOTES.index("복구 -")), (5, NOTES.rindex("복구"))])
        self.assertEqual(shown_secrets(payload), [])
        self.assertIn(MASKED, payload["matches"][0]["snippet"])
        (inside,) = build_archived_source_search(archive, "inner/notes.log", [KEY_GROUPS[1]])["matches"]
        self.assertEqual((inside["offset"], inside["snippet"]), (NOTES.index(KEY_GROUPS[1]), MASKED_HIT_SNIPPET))

    def test_sqlite_search_masks_the_value_and_keeps_its_place(self) -> None:
        from rapidtriage.api.app.runops import build_source_search

        path = self.write_database(NOTES)
        (match,) = build_source_search(path, ["끝"])["matches"]
        self.assertEqual((match["row_number"], match["offset"]), (1, NOTES.index("끝")))
        self.assertEqual(shown_secrets(match), [])
        (inside,) = build_source_search(path, [KEY_GROUPS[1]])["matches"]
        self.assertEqual((inside["offset"], inside["snippet"]), (NOTES.index(KEY_GROUPS[1]), MASKED_CELL_SNIPPET))

    def test_binary_search_masks_secret_bytes_in_text_and_hex(self) -> None:
        from rapidtriage.api.app.runops import build_source_search

        secret = f"mark {KEY} mark {PEM} mark"
        for name, data, width in (("bytes", secret.encode(), 1), ("utf-16", b"mark" + secret.encode("utf-16-le"), 2)):
            with self.subTest(name):
                path = self.write(f"{name}.dat", b"\0" * 64 + data + b"\0" * 64)
                matches = build_source_search(path, ["mark"])["matches"]
                self.assertEqual(matches[0]["offset"], 64)
                text = json.dumps(matches, ensure_ascii=False)
                spaced = [(".".join(secret) if width == 2 else secret) for secret in (*KEY_GROUPS, "QUJD")]
                self.assertEqual([secret for secret in spaced if secret in text], [])
                self.assertNotIn(" ".join(f"{byte:02x}" for byte in KEY_GROUPS[1].encode("utf-16-le" if width == 2 else "ascii")), text)
                self.assertEqual(len(matches[0]["snippet"]), len(matches[0]["hex_snippet"].split()))

    def test_values_that_only_look_like_secrets_are_shown(self) -> None:
        from rapidtriage.api.app.runops import (
            build_archived_source_search,
            build_source_search,
        )

        archive = self.write_zip(notes=ORDINARY.encode())
        matches = build_archived_source_search(archive, "inner/notes.log", ["표식"], context=2000)["matches"]
        self.assertEqual({match["snippet"] for match in matches}, {ORDINARY})
        (match,) = build_source_search(self.write_database(ORDINARY), ["표식"], context=2000)["matches"]
        self.assertEqual(match["snippet"], ORDINARY)
        # WHY: evidence: a program holds the first line of a key block as a constant; what stands behind it is no key.
        constant = b"\0" + ORDINARY.encode() + b"\0-----BEGIN RSA PRIVATE KEY-----\0mark 0123456789\0"
        (match,) = build_source_search(self.write("tool.exe", constant), ["mark"], context=500)["matches"]
        self.assertEqual(match["hex_snippet"].replace(" ", ""), constant[: 256].hex())
        self.assertIn("-----BEGIN RSA PRIVATE KEY-----.mark 0123456789.", match["snippet"])


class MailAttachmentMaskingTests(MaskingCase):
    def mail(self, name: str, text: str) -> str:
        """The document text of a mail with ``text`` attached as ``name``."""
        message = EmailMessage()
        message["From"], message["To"], message["Subject"] = "a@example.org", "b@example.org", "config"
        message.set_content("see attached\n")
        message.add_attachment(text, filename=name)
        return extract_document_text(self.write("mail.eml", message.as_bytes()), "eml").text

    def test_an_attached_text_file_is_masked_as_that_file_would_be(self) -> None:
        text = f"[Sessions\\host]\nHostName=example\nPassword={WINSCP_PASSWORD}\n"
        shown = self.mail("WinSCP.ini", text)
        self.assertIn("HostName=example", shown)
        self.assertNotIn(WINSCP_PASSWORD, shown)
        self.assertIn(f"Password={WINSCP_PASSWORD}", self.mail("notes.txt", text))


class RowMaskingTests(MaskingCase):
    """A mail row keeps the first lines of its body in the run's output; results and reports show them masked."""

    def rows(self, text: str) -> tuple[Path, dict[str, object]]:
        row = {"artifact_type": "email-message", "provider": "email", "supported": True, "path": "a.eml", "details": {"subject": "config", "body_preview": " ".join(text.split())}}
        payload = {
            "command": "artifacts",
            "kind": "email",
            "generated_at": "2026-01-05T00:00:00Z",
            "root": str(self.root),
            "provider": {"name": "email", "description": "", "target_platform": "any", "supported": True},
            "summary": {"artifact_count": 1, "artifact_type_counts": {"email-message": 1}},
            "artifacts": [row],
        }
        path = self.write("email.json", json.dumps(payload).encode())
        return path, {"outputs": {"artifacts_email": str(path)}}

    def test_run_search_finds_the_row_and_masks_what_it_shows(self) -> None:
        _, summary = self.rows(NOTES)
        for keyword in ("복구", KEY_GROUPS[1]):
            with self.subTest(keyword=keyword):
                (match,) = run_unified_search(summary, [keyword], include_ocr=False)["matches"]
                self.assertEqual(match["pointer"], "/artifacts/0")
                self.assertEqual(shown_secrets([match["preview"], match["title"], match["metadata"]]), [])
                self.assertIn(MASKED, match["metadata"]["details"]["body_preview"])
        _, summary = self.rows(ORDINARY)
        (match,) = run_unified_search(summary, ["표식"], include_ocr=False)["matches"]
        self.assertEqual(match["metadata"]["details"]["body_preview"], " ".join(ORDINARY.split()))

    def test_report_excerpt_is_masked(self) -> None:
        for text, shown in ((NOTES, MASKED), ("표식 010-1234-5678", "010-1234-5678")):
            source, _ = self.rows(text)
            bookmarked = case.create_or_update_case_payload(
                self.root / "case.json", source_path=source, source_pointer="/artifacts/0", review_status="relevant", include_in_report=True
            )
            (item,) = included_items({"items": bookmarked["bookmarks"]}, {})
            self.assertIn(shown, item.excerpt)
            self.assertEqual(shown_secrets(item.excerpt), [])


class MaskedTextTests(unittest.TestCase):
    def test_every_hit_is_placed_on_its_own_text_or_hidden(self) -> None:
        text = f"a {KEY} b\n{PEM} c {KEY} d\n"
        masked = MaskedText(Path("notes.txt"), text)
        self.assertEqual(masked.shown, redact_document_text(Path("notes.txt"), text))
        shown_places = {}
        for begin in range(len(text) - 1):
            place = masked.place(begin, begin + 1)
            if place is not None:
                self.assertEqual(masked.shown[place], text[begin])
                shown_places[text[begin]] = place
        for letter in "abcd":
            self.assertEqual(shown_places[letter], masked.shown.rindex(letter), letter)
        self.assertIsNone(masked.place(text.index("222222"), text.index("222222") + 6))
        self.assertIsNone(masked.place(text.index("QUJD"), text.index("QUJD") + 4))


if __name__ == "__main__":
    unittest.main()
