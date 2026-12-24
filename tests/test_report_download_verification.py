"""A case report download serves the bytes its export manifest records, or 409.

Format: ``rapidtriage-case-report.exports.json`` = ``{"command": "case-report.exports", "files": {variant: {size, sha256}}}``.
Sizes and SHA-256 values are computed here with ``hashlib``.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from rapidtriage.api.app.report_download import verified_case_report_response

    HAS_FASTAPI = True
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

MARKDOWN = "# 보고서\n\n- 검토 항목 수: 3\n".encode()
HTML = b"<!doctype html><p>report</p>"


def _record(data: bytes) -> dict[str, object]:
    return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for API tests")
class ReportDownloadTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.staging = base / "staging"
        self.staging.mkdir()
        environ = mock.patch.dict(os.environ, {"TMPDIR": str(self.staging)})
        environ.start()
        self.addCleanup(environ.stop)
        self.paths = {"md": base / "report.md", "html": base / "report.html", "manifest": base / "report.exports.json"}
        self.paths["md"].write_bytes(MARKDOWN)
        self.paths["html"].write_bytes(HTML)
        self.files = {"md": _record(MARKDOWN), "html": _record(HTML)}
        self.write_manifest()
        app = FastAPI()

        @app.get("/{variant}")
        def download(variant: str):
            return verified_case_report_response(self.paths, variant, "application/octet-stream")

        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    def write_manifest(self, **changes: object) -> bytes:
        raw = json.dumps({"command": "case-report.exports", "files": self.files, **changes}).encode()
        self.paths["manifest"].write_bytes(raw)
        return raw

    def assert_conflict(self, variant: str = "html") -> None:
        response = self.client.get(f"/{variant}")
        self.assertEqual(response.status_code, 409, response.content[:80])
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_recorded_bytes_are_sent_with_their_digest_and_no_copy_is_left(self) -> None:
        manifest = self.paths["manifest"].read_bytes()
        for variant, data in (("md", MARKDOWN), ("html", HTML), ("manifest", manifest)):
            with self.subTest(variant):
                response = self.client.get(f"/{variant}")
                self.assertEqual((response.status_code, response.content), (200, data))
                self.assertEqual(response.headers["etag"], f'"{hashlib.sha256(data).hexdigest()}"')
                self.assertEqual(list(self.staging.iterdir()), [])

    def test_changed_cut_or_grown_report_is_refused(self) -> None:
        for name, data in (("changed", b"X" + HTML[1:]), ("cut", HTML[:-1]), ("grown", HTML + b"\n"), ("empty", b"")):
            with self.subTest(name):
                self.paths["html"].write_bytes(data)
                self.assert_conflict()

    def test_size_and_digest_must_both_be_recorded_and_match(self) -> None:
        good = _record(HTML)
        for name, record in (
            ("no record", None),
            ("no size", {"sha256": good["sha256"]}),
            ("wrong size", {**good, "size": len(HTML) + 1}),
            ("text size", {**good, "size": str(len(HTML))}),
            ("no digest", {"size": good["size"]}),
            ("other digest", {**good, "sha256": "0" * 64}),
        ):
            with self.subTest(name):
                self.files["html"] = record
                self.write_manifest()
                self.assert_conflict()

    def test_true_is_not_the_size_of_a_one_byte_report(self) -> None:
        """JSON ``true`` is no number (RFC 8259 section 3), though Python's ``True == 1``."""
        self.paths["html"].write_bytes(b"x")
        self.files["html"] = {**_record(b"x"), "size": True}
        self.write_manifest()
        self.assert_conflict()

    def test_damaged_missing_or_foreign_manifest_blesses_nothing(self) -> None:
        raw = self.paths["manifest"].read_bytes()
        for name, data in (
            ("cut", raw[:-3]),
            ("not an object", b"[]"),
            ("another command", raw.replace(b"case-report.exports", b"case-report.example")),
            ("files is a list", b'{"command": "case-report.exports", "files": []}'),
            ("over 64 KiB", raw + b" " * (64 * 1024)),
        ):
            with self.subTest(name):
                self.paths["manifest"].write_bytes(data)
                self.assert_conflict()
                self.assert_conflict("manifest")
        self.paths["manifest"].unlink()
        self.assert_conflict()

    def test_a_missing_page_of_a_report_written_on_windows_is_restored(self) -> None:
        from rapidtriage.core.case_report import write_case_report_variant

        write_case_report_variant(MARKDOWN.decode(), self.paths["html"], "html")
        # WHY: up to this version the text formats were written with CRLF on Windows.
        rendered = self.paths["html"].read_bytes().replace(b"\n", b"\r\n")
        markdown = MARKDOWN.replace(b"\n", b"\r\n")
        self.paths["md"].write_bytes(markdown)
        self.files.update(md=_record(markdown), html=_record(rendered))
        self.write_manifest()
        self.paths["html"].unlink()
        self.assertEqual(self.client.get("/html").content, rendered)

    def test_a_missing_page_is_restored_when_only_a_note_has_windows_line_ends(self) -> None:
        from rapidtriage.core.case_report import write_case_report_variant

        text = "# 보고서\n\n- 메모: 첫 줄\r\n둘째 줄\n"
        for variant in ("md", "html"):
            write_case_report_variant(text, self.paths[variant], variant)
            self.files[variant] = _record(self.paths[variant].read_bytes())
        self.write_manifest()
        rendered = self.paths["html"].read_bytes()
        self.paths["html"].unlink()
        self.assertEqual(self.client.get("/html").content, rendered)

    def test_missing_variant_is_restored_only_from_the_recorded_markdown(self) -> None:
        from rapidtriage.core.case_report import write_case_report_variant

        write_case_report_variant(MARKDOWN.decode(), self.paths["html"], "html")
        rendered = self.paths["html"].read_bytes()
        self.files["html"] = _record(rendered)
        self.write_manifest()
        self.paths["html"].unlink()
        self.assertEqual(self.client.get("/html").content, rendered)
        self.assertEqual(self.paths["html"].read_bytes(), rendered)

        self.paths["html"].unlink()
        self.files["html"] = _record(rendered + b" ")
        self.write_manifest()
        self.assert_conflict()
        self.assertFalse(self.paths["html"].exists())

        self.files["html"] = _record(rendered)
        self.write_manifest()
        self.paths["md"].write_bytes(MARKDOWN.replace(b"3", b"4"))
        self.assert_conflict()
        self.assertFalse(self.paths["html"].exists())
        self.paths["md"].unlink()
        self.assert_conflict()
        self.assert_conflict("md")


if __name__ == "__main__":
    unittest.main()
