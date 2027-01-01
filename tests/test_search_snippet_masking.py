"""Secrets are masked in the snippets of a search in one source file, and only there: what is found stays the same."""

from __future__ import annotations

import base64
import datetime as dt
import json
import random
import re
import sqlite3
import tempfile
import unittest
import zipfile
from contextlib import closing
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows.system_extras import file_holds_store_secret
from rapidtriage.core import case
from rapidtriage.core.docs import extract_document_text
from rapidtriage.core.docs.redaction import (
    MASKED_CELL_SNIPPET,
    MASKED_FILE_SNIPPET,
    MASKED_HIT_SNIPPET,
    MASKED_IMAGE_SNIPPET,
    MASKED_ROW_SNIPPET,
    MaskedText,
    mask_shown_text,
    redact_document_text,
)
from rapidtriage.core.report_items import included_items
from rapidtriage.core.search import run_unified_search
from rapidtriage.core.search_index.engine.rows import _row_payload
from rapidtriage.core.source_reader import run_source_read
from rapidtriage.core.source_reader.search import (
    run_source_search,
    search_plain_text_source_stream,
)
from rapidtriage.core.text_edits import EditedText
from rapidtriage.core.timeline.report import build_timeline_report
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
                self.assertEqual({match["snippet"] for match in inside}, {MASKED_FILE_SNIPPET})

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

        secret = f"mark {KEY} mark -----BEGIN DSA PRIVATE KEY----- {PEM} mark"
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

        wrapped = self.write("wrapped.dat", b"\0mark " + KEY.replace("-444444", "-\r\n444444").encode() + b"\0")
        self.assertEqual(shown_secrets(build_source_search(wrapped, ["mark"])["matches"]), [])

    def test_sqlite_search_masks_a_key_that_names_the_row(self) -> None:
        from rapidtriage.api.app.runops import build_source_search

        path = self.root / "keys.sqlite"
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("CREATE TABLE keys (password TEXT PRIMARY KEY, note TEXT)")
            connection.execute("INSERT INTO keys VALUES (?, 'mark')", (KEY,))
            connection.commit()
        (match,) = build_source_search(path, ["mark"])["matches"]
        self.assertEqual(shown_secrets(match), [])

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
        constant = b"\0" + ORDINARY.encode() + b"\0-----BEGIN RSA PRIVATE KEY-----\0mark 0123456789\0-----END RSA PRIVATE KEY-----\0"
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
        row = {"artifact_type": "email-message", "provider": "email", "supported": True, "path": "a.eml", "details": {"subject": f"config {text[:70]}", "body_preview": " ".join(text.split())}}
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

    def test_image_text_is_masked_and_still_found(self) -> None:
        picture = self.write("shot.png", b"\x89PNG")
        self.write("shot.png.ocr.txt", f"복구 키 {KEY} 끝".encode())
        listing = self.write("files.json", json.dumps({"command": "files", "candidates": [{"path": str(picture), "name": "shot.png"}]}).encode())
        summary = {"outputs": {"files": str(listing)}}
        (match,) = run_unified_search(summary, ["복구"], sources=["ocr"])["matches"]
        self.assertEqual(match["preview"], f"복구 키 {MASKED} 끝")
        (inside,) = run_unified_search(summary, [KEY_GROUPS[1]], sources=["ocr"])["matches"]
        self.assertEqual(inside["preview"], MASKED_IMAGE_SNIPPET)

    def test_index_row_masks_title_snippet_and_fields(self) -> None:
        columns = dict.fromkeys(
            ("doc_id", "group_id", "size", "ts", "deleted", "sig_mismatch", "in_archive", "truncated"), 0
        ) | dict.fromkeys(
            ("kind", "locator", "analysis_id", "domain", "artifact_type", "path", "path2", "ts_wall", "ts_kind", "actor", "computer", "md5", "sha1", "sha256"), ""
        )
        columns |= {"collection": "artifacts", "title": f"key {KEY}", "ptext": f"제목\nkey {KEY} 끝", "pfields": json.dumps({"ocr": KEY})}
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.row_factory = sqlite3.Row
            names = ", ".join(f"? AS {name}" for name in columns)
            row = connection.execute(f"SELECT {names}", list(columns.values())).fetchone()
        for word, shown in (("끝", {"text": f"제목 key {MASKED} 끝"}), (KEY_GROUPS[1], {"text": MASKED_ROW_SNIPPET, "marks": []})):
            payload = _row_payload(row, tz=dt.timezone.utc, terms=[("text", word)], regexes=[], highlight=True, ts_kinds=None)
            self.assertEqual(payload["snippet"] | shown, payload["snippet"])
            self.assertEqual(shown_secrets([payload["title"], payload["snippet"], payload["fields"]]), [])
            self.assertEqual([item["term"] for item in payload["matched"]], [word])
            for start, end in payload["snippet"]["marks"]:
                self.assertEqual(payload["snippet"]["text"][start:end], word)

    def test_timeline_report_masks_what_an_event_says(self) -> None:
        event = {"timestamp": "2026-01-05T00:00:00Z", "source": "email", "event_type": "mail", "path": "a.eml", "summary": f"key {KEY}"}
        self.assertEqual(shown_secrets(build_timeline_report({"events": [event]})), [])

    def test_report_excerpt_is_masked(self) -> None:
        for text, shown in ((NOTES, MASKED), ("표식 010-1234-5678", "010-1234-5678")):
            source, _ = self.rows(text)
            bookmarked = case.create_or_update_case_payload(
                self.root / "case.json", source_path=source, source_pointer="/artifacts/0", review_status="relevant", include_in_report=True
            )
            (item,) = included_items({"items": bookmarked["bookmarks"]}, {})
            self.assertIn(shown, item.excerpt)
            self.assertEqual(shown_secrets([item.title, item.excerpt, item.details]), [])


class UnfinishedKeyTests(MaskingCase):
    """A private key without its last line: what is stored or copied loses all behind the first line, what is shown the key alone."""

    BODY = base64.b64encode(random.Random(5).randbytes(1190)).decode()
    HEAD = "-----BEGIN RSA PRIVATE KEY-----"

    def forms(self) -> dict[str, str]:
        """The ways such a key was seen to be written."""
        body, head = self.BODY, self.HEAD

        def wrapped(width: int) -> list[str]:
            return [body[at : at + width] for at in range(0, len(body), width)]

        lines = wrapped(64)
        whole = [head, *lines]
        return {
            "lf": head + "\n" + "\n".join(lines),
            "crlf": head + "\r\n" + "\r\n".join(lines),
            "cr only": head + "\r" + "\r".join(lines),
            "one line": head + " " + " ".join(lines),
            "cut in first line 30": head + "\n" + body[:30],
            "cut in first line 30 then text": head + "\n" + body[:30] + "\n[truncated]",
            "cut in first line 30 + ...": head + "\n" + body[:30] + "...",
            "cut in first 30 + quote": '{"k": "'+head + "\\n" + body[:30]+'"}',
            "cut 3rd line then ...": head + "\n" + "\n".join(lines[:2]) + "\n" + lines[2][:20] + "...",
            "mail > ": "\n> ".join(whole),
            "mail >> ": "\n>> ".join(whole),
            "ps backtick": "`\n".join(whole),
            "ps concat": '" + `\n"'.join(whole),
            "js concat": "\\n' +\n  '".join(whole),
            "c string": '\\n"\n"'.join(whole),
            "yaml indent": "\n    ".join(whole),
            "yaml list": "\n  - ".join(whole),
            "comment //": "\n// ".join(whole),
            "rem": "\nREM ".join(whole),
            "echo >>": " >> k.pem\necho ".join(whole),
            "grep -n": "\n".join(f"{i}:{x}" for i,x in enumerate(whole, 1)),
            "nl": "\n".join(f"{i:>6}\t{x}" for i,x in enumerate(whole, 1)),
            "grep file": "\n".join(f"id.pem:{x}" for x in whole),
            "log prefix": "\n".join(f"2026-01-05 10:00:00 {x}" for x in whole),
            "br": "<br>".join(whole),
            "xml &#10;": "&#10;".join(whole),
            "&#xD;": "&#xD;\n".join(whole),
            "table tab": "\t".join(whole),
            "csv": '","'.join(whole),
            "json arr": '",\n   "'.join(whole),
            "json dbl esc": "\\\\n".join(whole),
            "w32": head + "\n" + "\n".join(wrapped(32)),
            "w38": head + "\n" + "\n".join(wrapped(38)),
            "w76": head + "\n" + "\n".join(wrapped(76)),
            "zwsp": "\u200b\n".join(whole),
            "nul": "\0".join(whole),
            "fffd mid": head + "\n" + "\n".join(lines[:3]) + "\n" + lines[3][:20] + "\ufffd" + lines[3][21:] + "\n" + "\n".join(lines[4:]),
            "damaged line": head + "\n" + "\n".join(lines[:3]) + "\n??\x01??\n" + "\n".join(lines[4:]),
            "blank gap 70": head + "\n" + " "*70 + "\n" + "\n".join(lines),
            "Proc-Type": head + "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233\n\n" + "\n".join(lines),
            "PGP": "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\nComment: x\n\n" + "\n".join(lines),
            "PGP custom hdr": "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\nX-Foo: bar\n\n" + "\n".join(lines),
            "END typo": head + "\n" + "\n".join(wrapped(32)) + "\n-----END RSA PRIVATE KEY----",
            "putty": "PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 14\n" + "\n".join(lines),
            "putty cut30": "PuTTY-User-Key-File-2: ssh-rsa\nPrivate-Lines: 14\n" + body[:30],
            "putty w32": "Private-Lines: 14\n" + "\n".join(wrapped(32)),
        }

    def shown_of_key(self, text: str) -> int:
        """How many characters of the key ``text`` shows, counted in pieces of 12."""
        joined = re.sub(r"\s", "", text)
        return 12 * sum(self.BODY[at : at + 12] in joined for at in range(0, len(self.BODY) - 11, 12))

    def test_no_form_is_stored_copied_or_shown(self) -> None:
        for name, text in self.forms().items():
            with self.subTest(name):
                self.assertEqual(self.shown_of_key(mask_shown_text(Path("k.txt"), text)), 0)
                path = self.write("k.txt", text.encode())
                self.assertEqual(self.shown_of_key(redact_document_text(path, text)), 0)
                self.assertEqual(self.shown_of_key(extract_document_text(path, "txt").text), 0)
                self.assertTrue(file_holds_store_secret(path))

    def test_stored_text_ends_at_a_first_line_even_without_a_key(self) -> None:
        path = self.write("steal.txt", f'$m = "{self.HEAD}"\nmarkword\n'.encode())
        self.assertNotIn("markword", extract_document_text(path, "txt").text)
        self.assertTrue(file_holds_store_secret(path))

    def test_evidence_behind_a_first_line_alone_is_shown(self) -> None:
        for text in (
            f'$m = "{self.HEAD}"\nCopy-Item \\\\10.0.0.5\\drop\nhttp://evil.example/up\n',
            f'findstr /s "{self.HEAD}" C:\\Users\\kim\\*.pem > C:\\temp\\out.txt',
            f'grep -r "{self.HEAD}" /home/kimcheolsu/projects/clients/archive/secretkeys',
            f"{self.HEAD}\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nplain words",
            f"{self.HEAD} done",
            "Private-Lines: 8\nplain words\n",
        ):
            self.assertEqual(mask_shown_text(Path("a.txt"), text), text)

    def test_text_between_and_behind_the_lines_of_a_key_is_shown(self) -> None:
        mask = "[RSA PRIVATE KEY — 본문 저장하지 않음]"
        first, second = self.BODY[:64], self.BODY[64:128]
        for text, shown in (
            (f"a {self.HEAD}\n{first}\n{second}\n then evidence", f"a {mask}\n then evidence"),
            (f"10:00 {self.HEAD}\n10:01 {first}\n10:02 {second}\n10:03 stop", f"10:00 {self.HEAD}\n10:01 {mask}\n10:02 {mask}\n10:03 stop"),
            (f"{self.HEAD}\n\nx {PEM}\nend", f"{self.HEAD}\n\nx {mask}\nend"),
        ):
            self.assertEqual(mask_shown_text(Path("a.txt"), text), shown)

    def test_zeros_of_a_hex_dump_are_shown(self) -> None:
        for text in ("ff" + "0" * 48 + "ff", "0000000" + " 000000" * 8):
            self.assertEqual(mask_shown_text(Path("a.txt"), text), text)


class MaskedTextTests(unittest.TestCase):
    def snippet(self, masked: MaskedText, begin: int, end: int, around: int = 0) -> str:
        before, after = min(begin, around), min(len(masked.text) - end, around)
        return masked.snippet(begin, end, before=before, after=after, hidden="hidden")

    def test_every_hit_shows_its_own_text_or_is_hidden(self) -> None:
        text = f"a {KEY} b\n{PEM} c {KEY} d\n"
        masked = MaskedText(Path("notes.txt"), text)
        secret = {place for part in (KEY, PEM) for place in range(text.index(part), text.index(part) + len(part))}
        secret |= set(range(text.rindex(KEY), text.rindex(KEY) + len(KEY)))
        for begin in range(len(text)):
            self.assertEqual(self.snippet(masked, begin, begin + 1), "hidden" if begin in secret else text[begin])
        self.assertEqual(self.snippet(masked, 0, 1, len(text)), masked.shown)
        self.assertEqual(self.snippet(masked, text.index("c "), text.index("c ") + 1, 4), "[RSA PRIVATE KEY — 본문 저장하지 않음] c " + MASKED)

    def test_many_hits_mask_the_text_once(self) -> None:
        masked = MaskedText(Path("notes.txt"), f"word {KEY} {PEM}\n" * 50)
        with patch("rapidtriage.core.docs.redaction.EditedText", wraps=EditedText) as made:
            for begin in range(0, len(masked.text), 3):
                self.snippet(masked, begin, begin + 2)
        self.assertEqual(made.call_count, 1)


if __name__ == "__main__":
    unittest.main()
