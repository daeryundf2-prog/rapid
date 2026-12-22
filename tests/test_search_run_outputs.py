"""Keyword search over the files of a finished run: every hit must name the row and the evidence file it came from."""

from __future__ import annotations

import json
import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path
from typing import ClassVar

from rapidtriage.core.case_db import open_case_database
from rapidtriage.core.case_db.helpers import worker_record_index_text
from rapidtriage.core.columnar_store import (
    query_columnar_artifact_records,
    write_parquet_artifacts,
)
from rapidtriage.core.keyword_packs import KeywordPackError, resolve_keyword_packs
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME
from rapidtriage.core.search import run_unified_search
from rapidtriage.core.search.sources import (
    search_docs,
    search_files,
    search_indicators,
    search_ioc_scanner_hits,
    search_ocr,
)


class RunOutputCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def write(self, name: str, payload: object) -> str:
        path = self.root / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return str(path)

    def assert_pointers_resolve(self, output: str, matches: list[dict[str, object]]) -> None:
        """RFC 6901: the pointer of a hit must select exactly the row kept in its metadata."""
        document = json.loads(Path(output).read_text(encoding="utf-8"))
        for match in matches:
            _, member, index = str(match["pointer"]).split("/")
            self.assertEqual(document[member][int(index)], match["metadata"])


class IndicatorSearchTests(RunOutputCase):
    PAYLOAD: ClassVar[dict[str, object]] = {
        "indicators": [
            {"type": "domain", "value": "calm.example", "sources": [{"path": "/case/a.txt"}]},
            {"type": "domain", "value": "Beacon.example", "sources": [{"source_path": "/case/b.txt"}, {"path": "/case/a.txt"}]},
        ],
        "ioc_scanner_hits": [
            {"rule_id": "R1", "type": "ipv4", "value": "203.0.113.5", "sources": [{"path": "/case/a.txt"}]},
            "damaged row",
            {"rule_id": "R2", "type": "domain", "value": "beacon.example", "sources": [{"path": "/case/proxy.log"}]},
            {"rule_id": "R3", "type": "domain", "value": "beacon.example", "sources": []},
        ],
    }

    def test_scanner_hits_keep_their_own_row_and_source_file(self) -> None:
        output = self.write("indicators.json", self.PAYLOAD)
        matches = search_ioc_scanner_hits(Path(output), ["beacon"], limit=0)
        self.assertEqual(
            [(m["title"], m["path"], m["pointer"]) for m in matches],
            [
                ("IOC scanner: R2 domain:beacon.example", "/case/proxy.log", "/ioc_scanner_hits/2"),
                ("IOC scanner: R3 domain:beacon.example", "", "/ioc_scanner_hits/3"),
            ],
        )
        self.assert_pointers_resolve(output, matches)
        self.assertEqual(search_ioc_scanner_hits(Path(output), ["203.0.113.50"], limit=0), [])

    def test_both_lists_are_searched_under_one_limit(self) -> None:
        output = self.write("indicators.json", self.PAYLOAD)
        for limit, kinds in ((0, ["domain", "ioc-scanner-hit", "ioc-scanner-hit"]), (2, ["domain", "ioc-scanner-hit"]), (1, ["domain"])):
            with self.subTest(limit=limit):
                matches = search_indicators({"indicators": output}, ["beacon"], limit=limit)
                self.assertEqual([m["kind"] for m in matches], kinds)
                self.assertEqual(matches[0]["path"], "/case/b.txt")
                self.assert_pointers_resolve(output, matches)


class FileSearchTests(RunOutputCase):
    def test_all_keywords_of_a_row_are_named_and_damaged_rows_keep_the_numbering(self) -> None:
        output = self.write("files.json", {"candidates": [
            {"path": "/case/one.txt", "name": "one.txt", "categories": ["documents"]},
            None,
            {"path": "/case/Invoice-2024.pdf", "name": "Invoice-2024.pdf", "categories": ["documents", "finance"]},
            {"path": "/case/\u1100\u1167\u11bc\u110b\u1167\u11bc.txt", "name": "x"},
        ]})
        matches = search_files({"files": output}, ["2024", "missing", "invoice"], limit=0)
        self.assertEqual([(m["pointer"], m["matched_keywords"], m["kind"]) for m in matches],
                         [("/candidates/2", ["2024", "invoice"], "documents,finance")])
        self.assert_pointers_resolve(output, matches)
        # WHY: a name in the NFD encoding is found by the composed keyword an analyst types.
        self.assertEqual([m["pointer"] for m in search_files({"files": output}, ["\uacbd\uc601"], limit=0)], ["/candidates/3"])

    def test_cut_output_file_still_gives_the_rows_before_the_cut(self) -> None:
        output = Path(self.write("files.json", {"candidates": [{"path": f"/case/plan-{n}.txt"} for n in range(3)]}))
        text = output.read_text(encoding="utf-8")
        output.write_text(text[: text.index("plan-2")], encoding="utf-8")
        self.assertEqual(len(search_files({"files": str(output)}, ["plan"], limit=0)), 2)


class EscapedValueSearchTests(RunOutputCase):
    """RFC 8259 section 7: a backslash, a quote and a control character are written escaped in JSON text, the value itself is not."""

    ROW: ClassVar[dict[str, object]] = {
        "path": "C:\\Users\\kim\\a.docx", "name": "a.docx", "artifact_type": "sample",
        "details": {"note": 'he said "send it"\tnow\nkim \\new\\table', "literal": "\\u0041 \\n"},
    }
    FOUND = ("C:\\Users\\kim", 'said "send', "it\"\tnow", "\\new\\table", "\\u0041", "\\n")
    # WHY: only the JSON format contains these; the evidence value does not.
    NOT_FOUND = ("C:\\\\Users", '\\"send', "tnow", "nkim")

    def outputs(self) -> dict[str, str]:
        event = {"timestamp": "2024-01-01T00:00:00Z", "event_type": "e", "path": self.ROW["path"], "summary": self.ROW["details"]["note"], "source": self.ROW["details"]["literal"]}
        indicator = {"type": "path", "value": self.ROW["path"], "note": self.ROW["details"]}
        return {
            "files": self.write("files.json", {"candidates": [{"path": self.ROW["path"], "name": "a.docx"}]}),
            "artifacts_sample": self.write("sample.json", {"artifacts": [self.ROW]}),
            "timeline": self.write("timeline.json", {"events": [event]}),
            "indicators": self.write("indicators.json", {"indicators": [indicator], "ioc_scanner_hits": [{**indicator, "rule_id": "R"}]}),
        }

    def test_values_are_found_as_they_read_in_every_source_and_backend(self) -> None:
        database = self.root / CASE_DB_FILE_NAME
        summary = {"root": str(self.root), "output_dir": str(self.root), "outputs": {**self.outputs(), "case_db": str(database)}}
        open_case_database(database).import_run_output(summary, case_id="synthetic", hash_files=False)
        notes = ["artifacts", "indicators", "indicators", "timeline"]
        everywhere = sorted([*notes, "files"])
        for indexed in (False, True):
            for keywords, mode, expected in (
                *(([keyword], "exact", everywhere if keyword in str(self.ROW["path"]) else notes) for keyword in self.FOUND),
                *(([keyword], "exact", []) for keyword in self.NOT_FOUND),
                ([r"C:\\Users\\\w+\\a"], "regex", everywhere),
            ):
                with self.subTest(indexed=indexed, keywords=keywords):
                    result = run_unified_search(summary, keywords, search_mode=mode, include_ocr=False, include_analysis=False, use_case_db=indexed)
                    self.assertEqual(result["backend"], "fts" if indexed else "scan")
                    self.assertEqual(sorted(match["source"] for match in result["matches"]), expected)

    def test_case_search_names_the_path_keyword(self) -> None:
        database = open_case_database(self.root / "case.db")
        database.import_run_output({"root": str(self.root), "outputs": {"artifacts_sample": self.outputs()["artifacts_sample"]}}, case_id="synthetic", hash_files=False)
        for keyword in ("C:\\Users\\kim", "Users\\KIM", "new\\table"):
            matches = database.search_case(case_id="synthetic", keywords=[keyword])["matches"]
            self.assertEqual([match["matched_keywords"] for match in matches], [[keyword]], keyword)

    def test_worker_record_index_text_holds_the_values_as_they_read(self) -> None:
        text = worker_record_index_text({**self.ROW, "provider": "rapid-worker"})
        for keyword in self.FOUND:
            self.assertIn(keyword, text)

    @unittest.skipUnless(find_spec("pyarrow") and find_spec("duckdb"), "needs the columnar extra")
    def test_columnar_query_finds_the_path(self) -> None:
        store = self.root / "rows.parquet"
        record = {
            "schema": "ArtifactRecordV1", "artifact_id": "A1", "artifact_family": "f", "artifact_type": "t", "parser": "p", "parser_version": "1",
            "source": {"case_id": "C", "source_id": "S", "source_path": "x", "offset": 0, "length": 1, "hashes": {"sha256": "ab" * 32}},
            "confidence": 0.5, "validation_required": True, "commercial_grade_ready": False, "commercial_grade_blockers": ["v"],
            "legal_limitations": ["l"], "fields": {"event_id": 7, "target": self.ROW["path"], "note": "100% of file_1"},
        }
        self.assertEqual(write_parquet_artifacts([record], output_path=store).record_count, 1)
        for keyword, count in (
            ("C:\\Users\\KIM", 1), ('"event_id": 7', 1), ("C:\\Users\\lee", 0), ("100% OF", 1), ("file_1", 1),
            # WHY: % and _ stand for other text in the LIKE pattern format; the evidence has no such text.
            ("k_m", 0), ("100%file", 0), ("file%1", 0), ("_", 1), ("50%", 0),
        ):
            self.assertEqual(query_columnar_artifact_records(parquet_path=store, keyword=keyword)["total_count"], count, keyword)


class DocumentSearchTests(RunOutputCase):
    def test_pointer_names_the_result_row_or_else_the_candidate_row(self) -> None:
        texts = {"a.txt": "nothing here", "b.txt": "the SECRET plan", "c.txt": "another secret", "d.txt": "secret but unreadable"}
        for name, text in texts.items():
            (self.root / name).write_text(text, encoding="utf-8")
        path = {name: str(self.root / name) for name in texts}
        output = self.write("docs.json", {
            "candidates": [{"path": path[name], "kind": "txt"} for name in texts],
            "results": [{"path": path["a.txt"]}, {"path": path["c.txt"]}],
            "extraction_errors": [{"path": path["d.txt"], "error_type": "TooLarge", "message": "9 GB", "size": 9}],
        })
        matches, errors = search_docs({"docs": output}, ["secret"], limit=0)
        self.assertEqual([(m["title"], m["pointer"]) for m in matches], [("b.txt", "/candidates/1"), ("c.txt", "/results/1")])
        # WHY: an unread document is reported, so "no hit" is not taken as evidence of absence.
        self.assertEqual([(e["path"], e["error"], e["size"]) for e in errors], [(path["d.txt"], "TooLarge: 9 GB", 9)])

    def test_a_vanished_document_is_an_error_not_a_miss(self) -> None:
        output = self.write("docs.json", {"candidates": [{"path": str(self.root / "gone.txt"), "kind": "txt"}]})
        matches, errors = search_docs({"docs": output}, ["secret"], limit=0)
        self.assertEqual((matches, [e["reason"] for e in errors]), ([], ["text-extraction-failed"]))


class OcrSidecarSearchTests(RunOutputCase):
    def test_sidecar_text_is_attributed_to_its_image(self) -> None:
        for name in ("scan1.png", "scan2.PNG", "note.docx"):
            (self.root / name).write_bytes(b"x")
        (self.root / "scan1.png.ocr.txt").write_text("empty page", encoding="utf-8")
        (self.root / "scan2.txt").write_text("Transfer 5000 EUR", encoding="utf-8")
        (self.root / "note.txt").write_text("Transfer of a document, not an image", encoding="utf-8")
        output = self.write("files.json", {"candidates": [{"path": str(self.root / n)} for n in ("scan1.png", "note.docx", "scan2.PNG")]})
        matches, errors = search_ocr({"files": output}, ["transfer"], limit=0, live_ocr=False)
        self.assertEqual([(m["path"], m["pointer"]) for m in matches], [(str(self.root / "scan2.PNG"), "/candidates/2")])
        self.assertEqual(matches[0]["metadata"]["ocr_sidecar_path"], str(self.root / "scan2.txt"))
        self.assertEqual(errors, [])

    def test_a_korean_ansi_or_utf16_sidecar_is_read(self) -> None:
        output = self.write("files.json", {"candidates": [{"path": str(self.root / "scan1.png")}]})
        for encoding in ("cp949", "utf-16", "utf-8-sig"):
            with self.subTest(encoding=encoding):
                (self.root / "scan1.txt").write_text("급여대장 확인", encoding=encoding)
                matches, errors = search_ocr({"files": output}, ["급여대장"], limit=0, live_ocr=False)
                self.assertEqual([m["pointer"] for m in matches], ["/candidates/0"])
                self.assertEqual(matches[0]["preview"], "급여대장 확인")
                self.assertEqual(errors, [])


class KeywordPackFileTests(RunOutputCase):
    def resolve(self, payload: object, *typed: str) -> list[str]:
        return resolve_keyword_packs(typed, pack_files=[Path(self.write("pack.json", payload))])

    def test_every_documented_shape_gives_all_its_keywords(self) -> None:
        self.assertEqual(self.resolve(["wire", "Mule"]), ["wire", "Mule"])
        self.assertEqual(self.resolve({"keywords": ["wire"], "packs": {"ko": ["\ub300\ud3ec\ud1b5\uc7a5"], "en": ["mule", "drop"]}}),
                         ["wire", "\ub300\ud3ec\ud1b5\uc7a5", "mule", "drop"])

    def test_numbers_without_quotes_are_keywords(self) -> None:
        path = self.root / "numbers.json"
        path.write_text('{"keywords": [1012345678, 1.10, true, null], "packs": {"accounts": [35200123456789012345]}}', encoding="utf-8")
        self.assertEqual(resolve_keyword_packs([], pack_files=[path]), ["1012345678", "1.10", "35200123456789012345"])

    def test_typed_keywords_come_first_and_case_variants_are_one_keyword(self) -> None:
        self.assertEqual(self.resolve([" WIRE ", "", "drop"], "wire", "Mule"), ["wire", "Mule", "drop"])

    def test_unusable_files_are_an_error_not_an_empty_search(self) -> None:
        with self.assertRaises(KeywordPackError):
            self.resolve("wire")
        broken = self.root / "broken.json"
        broken.write_text('["wire", ', encoding="utf-8")
        for path in (broken, self.root / "missing.json"):
            with self.subTest(path=path.name), self.assertRaises(KeywordPackError):
                resolve_keyword_packs([], pack_files=[path])
        with self.assertRaises(KeywordPackError):
            resolve_keyword_packs([], pack_names=["no-such-pack"])

    def test_a_pack_whose_keywords_cannot_be_read_is_an_error(self) -> None:
        for payload in ({"terms": ["급여"]}, {"keywords": []}, {"packs": {"ko": {"keywords": ["급여"]}}}):
            with self.subTest(payload=payload), self.assertRaises(KeywordPackError):
                self.resolve(payload, "typed")
        path = self.root / "ansi.json"
        path.write_text('["급여"]', encoding="cp949")
        with self.assertRaises(KeywordPackError):
            resolve_keyword_packs(["typed"], pack_files=[path])
        path.write_text('["급여"]', encoding="utf-8-sig")
        self.assertEqual(resolve_keyword_packs([], pack_files=[path]), ["급여"])


if __name__ == "__main__":
    unittest.main()
