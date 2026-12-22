"""Rules whose input no collector wrote: the fields are now read from independently built files."""

from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.artifacts.generic.documents import collect_document_metadata_risk
from rapidtriage.artifacts.generic.ole import ole_object_storages
from tests.test_audit_rule_conclusions import run_rows

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PACKAGE_REL = "http://schemas.openxmlformats.org/package/2006/relationships"


def collected(collector, files: dict[str, bytes]) -> dict[str, dict[str, object]]:
    """``{file name: row}`` of a collector over one folder."""
    with tempfile.TemporaryDirectory() as temp:
        for name, data in files.items():
            (Path(temp) / name).write_bytes(data)
        return {Path(row.path).name: {"artifact_type": row.artifact_type, "path": row.path, "details": row.details} for row in collector(Path(temp))}


def ooxml(parts: dict[str, str]) -> bytes:
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "x"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("[Content_Types].xml", "<Types/>")
            for name, text in parts.items():
                archive.writestr(name, text)
        return path.read_bytes()


def pdf(updates: int, *, linearized: bool = False) -> bytes:
    """ISO 32000-1 7.5: one object per section; each section's trailer names the previous one with /Prev."""
    body = bytearray(b"%PDF-1.7\n")
    if linearized:
        body += b"1 0 obj\n<< /Linearized 1 /N 1 >>\nendobj\n"
    offsets: list[int] = []
    for number in range(updates + (2 if linearized else 1)):
        item = len(body)
        body += b"%d 0 obj\n<< /Producer (p) >>\nendobj\n" % (number + 2)
        offsets.append(len(body))
        body += b"xref\n%d 1\n%010d 00000 n \ntrailer\n<< /Size %d /Info 2 0 R" % (number + 2, item, number + 3)
        if len(offsets) > 1:
            body += b" /Prev %d" % offsets[-2]
        body += b" >>\nstartxref\n%d\n%%%%EOF\n" % offsets[-1]
    return bytes(body)


class DocumentContentTests(unittest.TestCase):
    def test_pdf_updates_are_the_sections_after_the_first_save(self) -> None:
        """ISO 32000-1 7.5.6 (incremental updates) and Annex F: a linearized file has two sections and two %%EOF by itself."""
        rows = collected(
            collect_document_metadata_risk,
            {"plain.pdf": pdf(0), "signed.pdf": pdf(2), "web.pdf": pdf(0, linearized=True), "webedit.pdf": pdf(1, linearized=True), "cut.pdf": pdf(2).replace(b"/Prev", b"/Prex", 1).replace(b"/Prev ", b"/Prev 9")},
        )
        counts = {name: row["details"].get("incremental_update_count") for name, row in rows.items()}
        self.assertEqual({key: counts[key] for key in ("plain.pdf", "signed.pdf", "web.pdf", "webedit.pdf")}, {"plain.pdf": 0, "signed.pdf": 2, "web.pdf": 0, "webedit.pdf": 1})
        self.assertIsNone(counts["cut.pdf"])
        flags, _ = run_rows({"document": list(rows.values())})
        self.assertEqual(
            sorted(item["evidence"]["document"] for item in flags["documents.pdf_incremental_update"]), ["signed.pdf", "webedit.pdf"]
        )

    def test_authors_objects_and_dde_of_office_packages(self) -> None:
        """ECMA-376 17.13.5 (w:ins/w:del w:author), 17.13.4 (comments), 17.16.5.17 (DDEAUTO), 18.14.4 (ddeLink); body text is no attribute."""
        relationship = f'<Relationships xmlns="{PACKAGE_REL}"><Relationship Id="rId5" Type="{REL}/oleObject" Target="embeddings/oleObject1.bin"/><Relationship Id="rId6" Type="{REL}/package" Target="embeddings/chart.xlsx"/></Relationships>'
        document = (
            f'<w:document xmlns:w="{W}"><w:body><w:p><w:ins w:id="1" w:author="Lee &amp; Co" w:date="2024-05-01T00:00:00Z"><w:r><w:t>x</w:t></w:r></w:ins>'
            '<w:r><w:t>w:author="Nobody"</w:t></w:r><w:r><w:instrText>DDE</w:instrText></w:r><w:r><w:instrText>AUTO c:\\\\windows\\\\cmd.exe</w:instrText></w:r></w:p></w:body></w:document>'
        )
        comments = f'<w:comments xmlns:w="{W}"><w:comment w:id="0" w:author="Park" w:date="2024-05-01T00:00:00Z"/></w:comments>'
        rows = collected(
            collect_document_metadata_risk,
            {
                "a.docx": ooxml({"word/document.xml": document, "word/comments.xml": comments, "word/_rels/document.xml.rels": relationship}),
                "b.xlsx": ooxml({"xl/comments1.xml": "<comments><authors><author>Choi</author><author>tc={0-1}</author></authors></comments>", "xl/externalLinks/externalLink1.xml": '<externalLink><ddeLink ddeService="cmd"/></externalLink>'}),
                "plain.docx": ooxml({"word/document.xml": f'<w:document xmlns:w="{W}"><w:body><w:p><w:r><w:t>DDEAUTO is a field</w:t></w:r></w:p></w:body></w:document>'}),
            },
        )
        details = {name: row["details"] for name, row in rows.items()}
        self.assertEqual((details["a.docx"]["tracked_change_authors"], details["a.docx"]["comment_authors"]), (["Lee & Co"], ["Park"]))
        self.assertEqual((details["a.docx"]["ole_object_count"], details["a.docx"]["dde_present"]), (1, True))
        self.assertEqual((details["b.xlsx"]["comment_authors"], details["b.xlsx"]["dde_present"]), (["Choi"], True))
        self.assertEqual((details["plain.docx"]["ole_object_count"], details["plain.docx"]["dde_present"]), (0, False))
        for row in rows.values():
            row["details"]["author"] = "Kim"
        flags, _ = run_rows({"document": list(rows.values())})
        self.assertEqual(flags["documents.tracked_authors_many"][0]["evidence"]["authors"], ["Lee & Co", "Park"])
        self.assertEqual(sorted(item["evidence"]["document"] for item in flags["documents.macro_or_ole"]), ["a.docx", "b.xlsx"])

    def test_embedded_objects_of_binary_office_files(self) -> None:
        """[MS-DOC] 2.1.10 ObjectPool storage, [MS-XLS] 2.1.7 embedding storages (MBD + 8 hex digits)."""
        names = ["ObjectPool/_1234567890/\x01Ole", "ObjectPool/_1234567890/CONTENTS", "ObjectPool/_1234567891/\x01Ole", "WordDocument", "MBD0001A2B3/Workbook", "MBDx/y"]
        self.assertEqual(ole_object_storages(names), {"ObjectPool/_1234567890", "ObjectPool/_1234567891", "MBD0001A2B3"})


if __name__ == "__main__":
    unittest.main()
