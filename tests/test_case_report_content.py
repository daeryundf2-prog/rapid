"""What a case report says: the evidence, the findings and the limits, in words a court can read."""

from __future__ import annotations

import base64
import io
import json
import re
import tempfile
import unittest
import zipfile
from pathlib import Path
from xml.etree import ElementTree

from PIL import Image

from rapidtriage.core.case_report import (
    build_case_report_markdown,
    report_templates,
    write_case_report_exports,
)
from rapidtriage.core.report_document import read_report
from rapidtriage.core.report_evidence import evidence_facts
from tests.report_pdf_reader import ReadPdf

IMAGE = "D:\\evidence\\노트북.dd"
FILESYSTEM = "D:\\work\\out\\_disk_image\\filesystem"
TEMPLATES = tuple(str(template["id"]) for template in report_templates())
SUMMARY = {
    "command": "run",
    "mode": "fraud",
    "root": IMAGE,
    "output_dir": "D:\\work\\out",
    "source": {
        "type": "raw", "source_path": IMAGE, "analysis_root": FILESYSTEM,
        "source_integrity": {"path": IMAGE, "size": 2048, "sha256": "a" * 64},
    },
    "disclosures": {
        "missing_tools": {},
        "caps": {"docs": ["docs:zip-nested"], "files": ["summary.brand_new_truncated"]},
        "timezone": {"evidence_timezone": {"name": "Korea Standard Time", "utc_offset": "+09:00"}},
    },
    "steps": [
        {"name": "docs", "status": "completed", "candidate_count": 4, "duration_ms": 1200, "warning_level": "notice",
         "cap_disclosures": ["docs:zip-nested"]},
        {"name": "files", "status": "completed", "candidate_count": 6, "warning_level": "warning",
         "cap_disclosures": ["summary.brand_new_truncated"]},
        *({"name": f"artifacts-{kind}", "status": "completed", "artifact_count": 0, "warning_level": "notice",
           "warning_messages": [f"{kind}: 수집된 행 없음"]} for kind in ("browser", "email", "linux-system")),
    ],
}


def item(name: str, changed: str, **extra: object) -> dict[str, object]:
    evidence = {
        "path": f"{FILESYSTEM}\\Users\\kim\\{name}", "name": name, "size": 28245,
        "original_modified_at": changed, "original_modified_at_origin": "listing",
        "hashes": {"md5": "1" * 32, "sha1": "2" * 40, "sha256": "3" * 64}, **dict(extra.pop("evidence", {})),  # type: ignore[call-overload]
    }
    return {
        "bookmark_id": f"RUN-X-{name}", "summary": name, "tags": [], "note": "", "reference": {}, "snapshot": {},
        "review": {"status": "relevant", "include_in_report": True}, "evidence": evidence, **extra,
    }


def report(*items: dict[str, object], template: str = "legal-handoff", summary: dict | None = None, case: dict | None = None,
           intake: dict | None = None, **metadata: object) -> str:
    return build_case_report_markdown(
        run_summary=SUMMARY if summary is None else summary,
        case_payload=case or {},
        submission_manifest={"generated_at": "2026-12-22T20:00:00+00:00", "items": list(items),
                             "summary": {"hashed_item_count": len(items), "skipped_count": 0}},
        metadata={"template": template, **metadata},
        intake_evidence=intake,
    )


def facts(text: str) -> dict[str, str]:
    """Label to value of the fact rows; the first one of a label."""
    found: dict[str, str] = {}
    for label, value in re.findall(r"^\| ([^|]+) \| (.*) \|$", text, re.MULTILINE):
        found.setdefault(label, value)
    return found


def body(text: str) -> str:
    """What a reader sees before the appendices."""
    return text.partition("\n")[2].partition("\n## 부록 1.")[0]


class SubmissionScopeTests(unittest.TestCase):
    def test_appendix_uses_the_same_selection_as_the_report(self) -> None:
        for command in ("indicators", "compare"):
            public = item("public.txt", "", reference={"command": command}, note="ExternalNote")
            private = item("private.txt", "", reference={"command": command}, note="InternalNote", review={"include_in_report": False})
            for template in TEMPLATES:
                text = report(public, case={"bookmarks": [private, public]}, template=template)
                self.assertNotIn("InternalNote", text)
                self.assertNotIn("private.txt", text)
                if template != "hash-only":
                    self.assertIn("ExternalNote", text.split("### 검토한 지표와 파일 비교")[1])


class CoverTests(unittest.TestCase):
    def test_an_empty_field_is_a_line_to_fill_in_and_never_a_name_the_tool_made_up(self) -> None:
        text = report(case={"case_id": "rapidtriage-case", "title": "rapidtriage run out"}, investigator="local-user")
        self.assertIn("# 디지털 증거 분석 보고서", text)
        cover = facts(text)
        for label in ("사건번호", "분석관", "소속 기관", "의뢰인"):
            self.assertEqual(set(cover[label]), {"\\", "_"}, label)
        self.assertEqual(cover["작성일"], "2026년 12월 23일")
        for made_up in ("미기재", "rapidtriage-case", "local-user", "rapidtriage run"):
            self.assertNotIn(made_up, body(text))

    def test_the_reviewer_signs_when_the_request_names_nobody(self) -> None:
        reviewed = item("a.docx", "2020-11-16T11:33:50+00:00",
                        reference={"command": "files", "case_db": {"reviewer": "홍길동"}})
        self.assertEqual(facts(report(reviewed))["분석관"], "홍길동")
        self.assertEqual(facts(report(reviewed, investigator="이순신"))["분석관"], "이순신")

    def test_an_appraisal_has_its_own_order_and_leaves_the_opinion_to_the_examiner(self) -> None:
        text = report(template="korean-expert", case_number="2026고합999", case_name="합성 사건", organization="한빛포렌식")
        self.assertEqual(
            re.findall(r"^## (\d\. .*)$", text, re.MULTILINE),
            ["1. 감정 사항", "2. 감정물", "3. 감정 방법", "4. 감정 결과", "5. 한계", "6. 감정 의견"],
        )
        self.assertEqual((facts(text)["사건번호"], facts(text)["사건명"], facts(text)["감정 기관"]), ("2026고합999", "합성 사건", "한빛포렌식"))
        self.assertIn("효력이 없습니다", text)
        opinion = text.partition("## 6. 감정 의견")[2].partition("## 부록")[0]
        self.assertEqual(opinion.strip().splitlines()[0][:2], "> ")
        written = report(template="korean-expert", conclusion="삭제된 문서가 복구되었습니다.", scope="삭제 여부")
        self.assertIn("삭제된 문서가 복구되었습니다.", written)
        self.assertIn("## 1. 감정 사항\n\n삭제 여부", written)


class EvidenceTests(unittest.TestCase):
    def test_the_evidence_is_the_chosen_image_with_its_hash_and_time_zone(self) -> None:
        shown = facts(body(report()).partition("## 1. 분석 대상")[2])
        self.assertEqual(shown["증거 이름"], "`노트북.dd`")
        self.assertEqual(shown["크기"], "2.0 KB (2,048바이트)")
        self.assertEqual(shown["SHA-256"], f"`{'a' * 64}`")
        self.assertIn("비교한 기록은 없습니다", shown["해시 확인"])
        self.assertIn("UTC+09:00", shown["증거의 시간대"])

    def test_a_hash_compared_at_intake_is_stated_with_its_result(self) -> None:
        compared = {"display_name": "노트북.dd", "size_bytes": 2048, "hash_compared_algorithm": "sha256",
                    "hash_reference": "user_expected", "hashes": {"sha256": "a" * 64}, "hash_checked_at": "2026-12-22T01:00:00+00:00"}
        shown = facts(report(intake={**compared, "hash_status": "matched"}))
        matched = shown["해시 확인"]
        broken = facts(report(intake={**compared, "hash_status": "mismatched"}))["해시 확인"]
        self.assertIn("해시(SHA-256)와 일치합니다", matched)
        self.assertNotIn("일치합니다", broken)
        self.assertIn("2026-12-22 10:00:00 (KST, UTC+09:00)", shown["해시 확인 시각"])


STORED = {"md5": "b" * 32, "sha1": "c" * 40}


class SegmentedImageTests(unittest.TestCase):
    """An E01 in several files: a run hashes the first one, and the acquisition hash is of the disk in all of them."""

    def shown(self, *, segments: int = 3, stored: dict[str, str] | None = STORED, **intake: object) -> dict[str, str]:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        image = Path(folder.name) / "rapidtriage-e01.json"
        files = [{"path": f"D:\\evidence\\disk.E{number:02d}", "size": 1000 + number} for number in range(1, segments + 1)]
        image.write_text(json.dumps({"segment_set_profile": {"segments": files}}), encoding="utf-8")
        source = {"type": "e01", "source_path": files[0]["path"],
                  "source_integrity": {**files[0], "sha256": "a" * 64, "hash_status": "computed",
                                       **({} if stored is None else {"stored_acquisition_hashes": stored})}}
        summary = {**SUMMARY, "root": files[0]["path"], "source": source, "outputs": {"e01": str(image)}}
        return facts(body(report(summary=summary, intake=intake or None)))

    def test_the_size_is_of_every_file_and_the_digest_names_the_one_it_covers(self) -> None:
        shown = self.shown()
        self.assertIn("파일 3개로 나뉨", shown["종류"])
        self.assertIn("3,006바이트", shown["크기"])
        self.assertNotIn("SHA-256", shown)
        self.assertIn("a" * 64, shown["SHA-256 (disk.E01)"])
        self.assertIn("나머지 2개 파일", shown["SHA-256 (disk.E01)"])

    def test_a_file_of_unknown_size_makes_the_size_a_subtotal(self) -> None:
        parts = [{"path": "/e/disk.001", "size": 600, "sha256": "a" * 64}, {"path": "/e/disk.002", "hash_status": "unavailable"}]
        empty = [{**parts[0], "size": 0}, parts[1]]
        for integrity, size in ((parts, "600바이트"), (empty, "0바이트")):
            with self.subTest(size=size):
                shown = dict(evidence_facts({"source": {"type": "raw", "source_path": "/e/disk.001", "source_integrity": integrity}}, None))
                self.assertTrue(shown["크기"].startswith(size))
                self.assertIn("2개 중 크기를 확인한 1개만 더한 소계", shown["크기"])
        with tempfile.TemporaryDirectory() as folder:
            image = Path(folder) / "image.json"
            image.write_text(json.dumps({"segment_set_profile": {"segments": [{"path": "/e/disk.E01", "size": 600}, {"path": "/e/disk.E02"}]}}), encoding="utf-8")
            source = {"type": "e01", "source_path": "/e/disk.E01", "source_integrity": [{"path": "/e/disk.E01", "size": 600}]}
            shown = dict(evidence_facts({"source": source, "outputs": {"e01": str(image)}}, None))
        self.assertIn("파일 2개로 나뉨", shown["종류"])
        self.assertIn("2개 중 크기를 확인한 1개만 더한 소계", shown["크기"])

    def test_the_stored_acquisition_hash_is_shown_apart_from_the_file_digest(self) -> None:
        for segments in (1, 3):
            with self.subTest(segments=segments):
                stored = self.shown(segments=segments)["이미지에 저장된 취득 해시"]
                self.assertIn(f"MD5 `{'b' * 32}`", stored)
                self.assertIn(f"SHA-1 `{'c' * 40}`", stored)

    def test_a_stored_hash_that_is_absent_or_unread_is_said(self) -> None:
        self.assertIn("저장된 값이 없습니다", self.shown(stored={})["이미지에 저장된 취득 해시"])
        self.assertIn("확인하지 못했습니다", self.shown(stored=None)["이미지에 저장된 취득 해시"])
        self.assertIn("비교한 기록은 없습니다", self.shown()["해시 확인"])

    def test_one_file_has_its_digest_without_a_note(self) -> None:
        shown = self.shown(segments=1)
        self.assertEqual(shown["SHA-256 (disk.E01)"], f"`{'a' * 64}`")
        self.assertEqual(shown["크기"], "1,001바이트")

    def test_a_comparison_shows_the_value_it_compared(self) -> None:
        shown = self.shown(hash_status="matched", hash_reference="ewf_embedded", hash_compared_algorithm="md5", hashes={"md5": "b" * 32})
        self.assertIn(f"MD5 `{'b' * 32}`", shown["디스크 내용의 해시"])
        self.assertTrue(shown["해시 확인"].startswith("디스크 내용의 해시가 이미지에 저장된 취득 해시(MD5)와 일치합니다."))

    def test_a_disk_that_was_not_hashed_is_said_to_be_unhashed(self) -> None:
        for status in ("media-not-hashed", "computed", "failed"):
            with self.subTest(status=status):
                shown = self.shown(hash_status=status, hashes={"md5": "", "sha1": "", "sha256": ""})
                self.assertTrue(shown["디스크 내용의 해시"].startswith("해시하지 않음"))
                self.assertIn("비교한 기록은 없습니다", shown["해시 확인"])
        self.assertNotIn("디스크 내용의 해시", self.shown(hash_status="not-requested"))

    def test_a_failed_hash_keeps_its_recorded_reason(self) -> None:
        shown = self.shown(hash_status="failed", hash_message="해시를 계산하는 동안 원본 파일이 바뀌었습니다: disk.E01", hashes={})
        self.assertEqual(shown["디스크 내용의 해시"], "해시하지 않음. 해시를 계산하는 동안 원본 파일이 바뀌었습니다: disk.E01")

    def test_a_missing_extraction_record_is_said(self) -> None:
        source = {"type": "e01", "source_path": IMAGE, "source_integrity": {"path": IMAGE, "size": 2048, "sha256": "a" * 64}}
        self.assertIn("첫 파일만의 크기", facts(report(summary={**SUMMARY, "source": source}))["크기"])


class FindingTests(unittest.TestCase):
    def test_an_item_is_named_by_its_place_in_the_evidence_and_its_time_in_both_zones(self) -> None:
        text = report(item("단가표.docx", "2020-11-16T11:33:50.1235137+00:00", note="거래처 단가"))
        block = facts(text.partition("### 2.1 단가표.docx")[2])
        self.assertEqual(block["종류"], "파일(.docx)")
        self.assertEqual(block["증거 안 위치"], "`노트북.dd` › `\\Users\\kim\\단가표.docx`")
        self.assertTrue(block["파일 수정 시각"].startswith("2020-11-16 20:33:50 (KST, UTC+09:00) / 2020-11-16 11:33:50 (UTC)"))
        self.assertEqual(block["크기"], "27.6 KB (28,245바이트)")
        self.assertEqual(block["분석관 메모"], "거래처 단가")
        self.assertEqual(block["인용 번호"], "`RUN-X-단가표.docx`")
        self.assertIn("2020-11-16T11:33:50.1235137+00:00", text.partition("증거 파일과 해시")[2])

    def test_the_paths_of_the_examiners_computer_are_in_one_section(self) -> None:
        for template in TEMPLATES:
            with self.subTest(template=template):
                text = report(item("a.docx", "2020-11-16T11:33:50+00:00"), template=template)
                before, _heading, places = text.partition("파일 위치\n")
                self.assertNotIn("D:\\", before)
                self.assertIn(IMAGE, places)
                self.assertIn("D:\\work\\out", places)

    def test_items_are_in_time_order_and_grouped_by_their_tag(self) -> None:
        text = report(
            item("늦은.txt", "2024-01-01T00:00:00+00:00"),
            item("이른.txt", "2020-01-01T00:00:00+00:00"),
            item("표.txt", "2023-01-01T00:00:00+00:00", tags=["외부 전송"]),
        )
        self.assertEqual(re.findall(r"^###+ (.*)$", body(text), re.MULTILINE),
                         ["태그: 외부 전송 (1건)", "2.1 표.txt", "태그 없음 (2건)", "2.2 이른.txt", "2.3 늦은.txt"])
        untagged = report(item("b.txt", "2024-01-01T00:00:00+00:00"), item("a.txt", "2020-01-01T00:00:00+00:00"))
        self.assertEqual(re.findall(r"^###+ (.*)$", body(untagged), re.MULTILINE), ["2.1 a.txt", "2.2 b.txt"])

    def test_a_deleted_file_carries_its_recovery_limit_to_the_front(self) -> None:
        deleted = {"status": "deleted", "limits": ["삭제된 파일입니다. 저장 위치는 지금 비어 있습니다."]}
        text = report(item("정리.docx", "2020-11-16T11:33:50+00:00", evidence={"deleted_file": deleted}),
                      item("견적.docx", "2020-11-16T11:33:49+00:00"))
        blocks = text.split("### 2.")[1:]
        self.assertIn("저장 위치는 지금 비어 있습니다.", facts(blocks[1])["상태"])
        self.assertIn("정리.docx (삭제됨)", text)
        self.assertRegex(body(text).partition("## 3. 한계")[2], r"1건은 삭제된 파일에서 복구한 것입니다")

    def test_a_time_of_the_copy_is_named_as_one(self) -> None:
        copied = item("a.txt", "", evidence={"original_modified_at": None, "original_modified_at_origin": None,
                                              "modified_at": "2026-10-01T00:00:00+00:00", "modified_at_subject": "acquired-copy",
                                              "modified_at_label": "수집 사본 파일 수정 시각(원본 아님)"})
        text = report(copied)
        self.assertIn("2026-10-01 09:00:00", facts(text.partition("### 2.1")[2])["분석한 사본의 수정 시각"])
        self.assertIn("2026-10-01 09:00:00 (사본)", text.partition("### 2.1")[0])
        self.assertIn("파일 1건의 수정 시각은 분석한 사본의 것만 있습니다", body(text))

    def test_a_picture_is_in_the_report_unless_the_template_leaves_it_out(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "공장.png"
            Image.new("RGB", (900, 600), (10, 120, 60)).save(path)
            photo = item("공장.png", "2020-11-16T11:33:50+00:00", evidence={"path": str(path)})
            text = report(photo)
            (data,) = re.findall(r"^\[img-1\]: data:image/jpeg;base64,(\S+)$", text, re.MULTILINE)
            with Image.open(io.BytesIO(base64.b64decode(data))) as shown:
                self.assertEqual(shown.format, "JPEG")
                self.assertLessEqual(max(shown.size), 900)
            self.assertNotIn("data:image", report(photo, template="hash-only"))

    def test_a_marked_item_that_could_not_be_carried_is_named(self) -> None:
        text = build_case_report_markdown(
            run_summary=SUMMARY, case_payload={},
            submission_manifest={"items": [], "skipped": [{"summary": "사라진.docx", "reason": "missing-or-not-file"}]},
        )
        self.assertIn("### 담지 못한 항목", text)
        self.assertRegex(text, r"- 사라진\.docx: .*[가-힣]")


class HostileTextTests(unittest.TestCase):
    def test_a_line_break_in_a_recorded_value_never_starts_a_block_of_its_own(self) -> None:
        forged = "값\n# 위조한 제목\n\n| 판정 | 위조 |\r## 위조"
        clean = report(item("a.docx", "2020-11-16T11:33:50+00:00", tags=["값"], note="값"),
                       case_number="값", organization="값", requester="값", title="값", investigator="값", conclusion="값")
        hostile = report(
            item("a.docx", "2020-11-16T11:33:50+00:00", tags=[forged], note=forged,
                 evidence={"name": forged, "path": "C:\\x\\" + forged}),
            case_number=forged, organization=forged, requester=forged, title=forged, investigator=forged, conclusion=forged.partition("\n")[2],
        )
        skeletons = []
        for text in (clean, hostile):
            blocks = read_report(text).blocks
            skeletons.append([(type(block).__name__, len(getattr(block, "rows", ()))) for block in blocks])
        self.assertEqual(*skeletons)


class WordingTests(unittest.TestCase):
    def test_the_body_has_no_internal_key_and_the_appendix_keeps_an_unknown_one(self) -> None:
        for template in TEMPLATES:
            with self.subTest(template=template):
                text = report(item("a.docx", "2020-11-16T11:33:50+00:00"), template=template)
                self.assertNotRegex(body(text), r"\b[a-z]+_[a-z_]+\b|docs:|artifacts-")
                self.assertNotIn("\u2014", text)
                self.assertIn("압축 파일 안에 다시 들어 있는 압축 파일은 열지 않았습니다.", text)
                self.assertIn("summary.brand_new_truncated", text.partition("### 내부 코드")[2])

    def test_every_sentence_ends_the_same_way(self) -> None:
        text = report(item("a.docx", "2020-11-16T11:33:50+00:00"), template="korean-expert")
        sentences = re.findall(r"^- (.*)$", text, re.MULTILINE)
        self.assertEqual([line for line in sentences if re.search(r"(?:음|함|됨|임|다)\.$", line) and not line.endswith("니다.")], [])

    def test_steps_that_found_nothing_are_one_sentence(self) -> None:
        text = report()
        self.assertEqual(text.count("개 항목은 확인했으나"), 1)
        steps = text.partition("## 부록 1.")[2].partition("## 부록 2.")[0]
        self.assertNotIn("Linux", steps)
        (absent,) = [line for line in text.splitlines() if line.startswith("다음 3개 항목은")]
        self.assertIn("Linux 시스템", absent)

    def test_a_report_without_run_records_says_what_is_unknown(self) -> None:
        for template in TEMPLATES:
            with self.subTest(template=template):
                limits = body(report(summary={}, template=template))
                self.assertIn("처리 한계 기록이 없어", limits)
                self.assertIn("해시 기록이 없어", limits)
                self.assertIn("같은 조건으로 재현할 수 있는지 확인할 수 없습니다", limits)


class ExportTests(unittest.TestCase):
    def test_every_format_carries_the_same_facts(self) -> None:
        markdown = report(item("단가표.docx", "2020-11-16T11:33:50+00:00"), case_number="2026-77", organization="한빛포렌식")
        with tempfile.TemporaryDirectory() as folder:
            paths = write_case_report_exports(markdown, Path(folder) / "rapidtriage-case-report.md")
            pdf = ReadPdf(Path(paths["pdf"]).read_bytes()).text
            html = Path(paths["html"]).read_text(encoding="utf-8")
            with zipfile.ZipFile(paths["docx"]) as archive:
                parts = {name: archive.read(name) for name in archive.namelist()}
        document = ElementTree.fromstring(parts["word/document.xml"])
        docx = "".join(document.itertext())
        for expected in ("한빛포렌식", "20:33:50 (KST, UTC+09:00)", "3" * 64, "RUN-X-단가표.docx"):
            for name, text in (("pdf", pdf), ("html", html), ("docx", docx)):
                with self.subTest(format=name, expected=expected):
                    self.assertIn(expected, text)
        styles = {node.get("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}val")
                  for node in document.iter() if node.tag.endswith(("}pStyle", "}tblStyle"))}
        self.assertLessEqual({"Title", "Heading1", "Heading2", "ListBullet", "ReportFacts", "ReportTable"}, styles)
        footer = parts["word/footer1.xml"].decode("utf-8")
        self.assertIn("NUMPAGES", footer)
        self.assertIn("2026-77", parts["word/header1.xml"].decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
