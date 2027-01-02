"""Every question of the evidence tree shows the number of rows that its list opens."""

from __future__ import annotations

import json
import os
import zipfile
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.pagination import DEFAULT_PAGE_LIMIT, docs_page
from rapidtriage.core.docs import run_docs_search
from rapidtriage.core.docs.formats import LISTED_DOC_EXTS
from rapidtriage.core.files.categories import CATEGORY_RULES
from rapidtriage.core.files.deleted_rows import deleted_positions
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.report_disclosures import collect_disclosures, failure_checks
from rapidtriage.core.run import run_triage_mode
from tests import ntfs_volume_gen as gen
from tests.search_index_fixture import build_fixture_run, write_kind

QUESTIONS = {"exec", "usb", "logon", "hidden", "photo", "docs", "mail", "browser", "download", "time"}


def docx(text: str) -> bytes:
    data = BytesIO()
    with zipfile.ZipFile(data, "w") as package:
        package.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        package.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>'
            f"{text}</w:t></w:r></w:p></w:body></w:document>",
        )
    return data.getvalue()


class Run:
    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir
        self.client = TestClient(create_app(RunJobStore(), require_auth=False), base_url="http://127.0.0.1")
        imported = self.client.post("/api/runs/import", json={"output_dir": str(output_dir)})
        assert imported.status_code == 201, imported.text
        self.base = f"/api/runs/{imported.json()['run_id']}"

    def get(self, path: str, params: dict[str, object] | None = None) -> dict:
        response = self.client.get(f"{self.base}/{path}", params=params)
        assert response.status_code == 200, response.text
        return response.json()

    def questions(self) -> dict[str, dict]:
        return {question["id"]: question for question in self.get("tree")["questions"]}

    def mail_kinds(self) -> list[str]:
        held = self.get("artifacts", {"limit": 1})["artifacts"]
        return [kind for kind in ("email", "email-clients", "cloud-export") if kind in held]

    def opened(self, rows: dict) -> tuple[int, list[dict]]:
        """Return the reported total and all pages the console can open for a question."""
        total, listed = self.open_page(rows, offset=0, limit=DEFAULT_PAGE_LIMIT)
        assert len(listed) == min(total, DEFAULT_PAGE_LIMIT)
        for offset in range(DEFAULT_PAGE_LIMIT, total, DEFAULT_PAGE_LIMIT):
            page_total, page = self.open_page(rows, offset=offset, limit=DEFAULT_PAGE_LIMIT)
            assert page_total == total
            assert len(page) == min(total - offset, DEFAULT_PAGE_LIMIT)
            listed.extend(page)
        return total, listed

    def open_page(self, rows: dict, *, offset: int, limit: int) -> tuple[int, list[dict]]:
        window = {"offset": offset, "limit": limit}
        if rows["collection"] == "files":
            page = self.get("files", {"scope": rows["category"], **window})
            return page["pagination"]["total"], page[rows["category"]]
        if rows["collection"] == "docs":
            page = self.get("docs", {"all": 1, **window})
            return page["pagination"]["total"], page["candidates"]
        if rows["collection"] == "timeline":
            page = self.get("timeline", {"view": "list", **window})
            return page["pagination"]["total"], page["events"]
        kinds = [rows["kind"]] if "kind" in rows else self.mail_kinds() if rows.get("category") == "mail" else []
        types = rows.get("types", [])
        page = self.get("artifacts", {"kind": kinds, "artifact_type": types, **window})
        found = [row for listed in page["artifacts"].values() for row in listed["artifacts"]]
        if "cross_kind" in page:
            return page["cross_kind"]["matched"], found
        [listed] = page["artifacts"].values()
        return listed["pagination"]["total"], found


@pytest.fixture(scope="module")
def image_run(tmp_path_factory: pytest.TempPathFactory) -> Run:
    folder = tmp_path_factory.mktemp("question-image")
    volume = gen.VolumeBuilder(7)
    documents = volume.makedirs("Users", "kim", "Documents")
    downloads = volume.makedirs("Users", "kim", "Downloads")
    volume.add_file(documents, "견적서.docx", docx("견적 금액"))
    volume.add_file(documents, "퇴사 전 정리.docx", docx("영업 비밀 목록"), deleted=True)
    volume.add_file(
        downloads,
        "원격지원.exe",
        b"MZ" + b"\0" * 300,
        ads={"Zone.Identifier": b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://download.example.test/remote.exe\r\n"},
    )
    image = folder / "kim.dd"
    gen.build_disk_image(image, bulk_files=2, bulk_dirs=1, builder=volume)
    # WHY: format: the rows below are those of the built-in reader; an installed Sleuth Kit would be used instead of it.
    with patch.dict(os.environ, {"PATH": ""}):
        run_triage_mode(image, mode="fraud", output_dir=folder / "out")
    return Run(folder / "out")


@pytest.fixture(scope="module")
def folder_run(tmp_path_factory: pytest.TempPathFactory) -> Run:
    fixture = build_fixture_run(tmp_path_factory.mktemp("question-folder"))
    run_dir, evidence, summary = fixture["run_dir"], fixture["evidence"], fixture["summary"]

    def rows(kind: str, **types: int) -> None:
        listed = [
            {"provider": kind, "artifact_type": name.replace("_", "-"), "path": str(evidence / f"{name}-{at}"), "details": {}}
            for name, number in types.items()
            for at in range(number)
        ]
        summary["outputs"][f"artifacts_{kind}"] = str(write_kind(run_dir, kind, listed))

    rows("windows-prefetch", prefetch_file=3, prefetch_invalid_content=2, prefetch_reference=5)
    rows("windows-execution", bam_schema_entry=2, amcache_device_pnp=4, bam_string_candidate=6)
    rows("windows-filesystem", zone_identifier=2, ads_stream_candidate=1, recycle_bin_entry=3, mft_record=9)
    rows("browser", browser_download=4, browser_history=7)
    rows("windows-system", usb_setupapi_device_install_candidate=2)
    rows("email", email_message=2, email_attachment=1)
    rows("email-clients", email_message=5)
    rows("media-image", media_image=2, media_image_unreadable=1)
    summary["summary"] = {"counts": {"document_candidates": 1, "timeline_events": 7}}
    fixture["summary_path"].write_text(json.dumps(summary, ensure_ascii=False), encoding="utf-8")
    return Run(run_dir)


@pytest.mark.parametrize("name", ["image_run", "folder_run"])
def test_every_question_counts_the_rows_it_opens(name: str, request: pytest.FixtureRequest) -> None:
    run: Run = request.getfixturevalue(name)
    questions = run.questions()
    assert set(questions) == QUESTIONS
    for question in questions.values():
        if question["rows"].get("kind") == "browser" and not question["count"]:
            continue
        total, listed = run.opened(question["rows"])
        assert (question["id"], question["count"]) == (question["id"], total)
        assert len(listed) == total
        if question["id"] == "time":
            timeline = run.output_dir / "rapidtriage-timeline.json"
            assert listed == json.loads(timeline.read_text(encoding="utf-8"))["events"]


def test_an_image_answers_with_the_files_of_the_evidence(image_run: Run) -> None:
    questions = image_run.questions()
    _, documents = image_run.opened(questions["docs"]["rows"])
    paths = [row["path"] for row in documents]
    assert len(paths) == len(set(paths))
    listed = {row["path"] for row in image_run.get("files", {"category": "documents", "limit": 1000})["candidates"]}
    assert listed <= set(paths)

    _, deleted = image_run.opened(questions["hidden"]["rows"])
    names = [row["name"].partition("-")[2] for row in deleted]
    assert "퇴사 전 정리.docx" in names
    records = [row["recovery"]["mft_ref"] for row in deleted]
    assert len(records) == len(set(records))
    assert questions["hidden"]["remark"].endswith("건은 별도")

    _, downloads = image_run.opened(questions["download"]["rows"])
    assert any(row["path"].endswith("원격지원.exe:Zone.Identifier") for row in downloads)

    assert questions["exec"]["count"] == 0
    assert questions["exec"]["remark"] == "읽지 못한 프리패치 12개, 읽을 수 없는 바로 가기 10개만 있음"


def test_an_answer_spans_the_collectors_that_hold_it(folder_run: Run) -> None:
    questions = folder_run.questions()
    counts = {name: question["count"] for name, question in questions.items()}
    assert counts["exec"] == 5
    assert counts["usb"] == 3
    assert counts["download"] == 6
    assert counts["mail"] == 7
    assert counts["photo"] == 2
    assert questions["photo"]["remark"] == "읽을 수 없는 사진 1개는 별도"
    assert questions["exec"]["remark"] == "읽지 못한 프리패치 2개는 별도"
    assert "remark" not in questions["usb"]
    assert questions["hidden"]["rows"]["collection"] == "files"


def test_every_document_format_of_the_file_list_is_in_the_document_list(tmp_path: Path) -> None:
    formats = CATEGORY_RULES["documents"]["extensions"]
    assert set(formats) <= LISTED_DOC_EXTS
    for suffix in (".docx", ".docm", ".dotx"):
        (tmp_path / f"문서{suffix}").write_bytes(docx("영업 비밀"))
    with zipfile.ZipFile(tmp_path / "문서.xlsb", "w") as archive:
        archive.writestr("xl/workbook.bin", b"\x83\x01\x00")
    listed = {row["kind"]: row for row in run_docs_search(tmp_path, ["영업"])["candidates"]}
    assert {kind: row["text_status"] for kind, row in listed.items()} == {
        "docx": "ok", "docm": "ok", "dotx": "ok", "xlsb": "unsupported",
    }
    assert listed["docm"]["matched"]


def test_pages_of_the_deleted_files_join_without_a_gap(image_run: Run) -> None:
    rows = image_run.questions()["hidden"]["rows"]
    total, listed = image_run.opened(rows)
    paged = [row for at in range(0, total, 2) for row in image_run.open_page(rows, offset=at, limit=2)[1]]
    assert [row["path"] for row in paged] == [row["path"] for row in listed]
    page = image_run.get("files", {"scope": "deleted", "extension": "docx"})
    assert [row["recovery"]["original_relative_path"] for row in page["deleted"]] == ["Users/kim/Documents/퇴사 전 정리.docx"]
    refused = image_run.client.get(f"{image_run.base}/files", params={"scope": "deleted", "path_prefix": "Users"})
    assert refused.status_code == 422


def test_a_file_extracted_twice_is_one_deleted_file() -> None:
    def row(relative: str, **more: object) -> dict[str, object]:
        return {"relative_path": relative, "is_deleted": True, "mft_ref": 7, **more}

    found = deleted_positions(
        {
            "candidates": [row("Users/a.tmp"), row("b.tmp", mft_ref=8), {"relative_path": "c", "is_deleted": None}],
            "inventory": [row("_deleted_mft/7-a.tmp"), {"relative_path": "d", "deletion_state": "deleted"}],
        }
    )
    assert {name: list(at) for name, at in found.items()} == {"candidates": [1], "inventory": [0, 1]}


def test_written_documents_and_mail_come_before_text_and_log_files() -> None:
    kinds = {"a": ("log", "2026-05-01"), "b": ("docx", "2024-01-01"), "c": ("txt", "2026-06-01"), "d": ("pst", "2025-01-01"), "e": ("html", "2026-07-01")}
    payload = {"candidates": [{"path": name, "kind": kind, "modified_at": when} for name, (kind, when) in kinds.items()], "results": []}
    page = docs_page(payload, all_candidates=True, documents_first=True, offset=0, limit=10)
    assert [(row["path"], row["record_index"]) for row in page["candidates"]] == [("d", 3), ("b", 1), ("e", 4), ("c", 2), ("a", 0)]
    unordered = docs_page(payload, all_candidates=True, offset=0, limit=10)
    assert [row["path"] for row in unordered["candidates"]] == ["a", "b", "c", "d", "e"]


def test_an_image_that_could_not_be_copied_whole_is_never_reported_as_complete(tmp_path: Path) -> None:
    image = tmp_path / "kim.dd"
    gen.build_disk_image(image, bulk_files=2, bulk_dirs=1)
    with patch.dict(os.environ, {"RAPIDTRIAGE_NATIVE_MIN_FREE_GB": "99999999", "PATH": ""}):
        summary = run_triage_mode(image, mode="fraud", output_dir=tmp_path / "out")
    assert summary["plan"]["outcome"] == "partial"
    limits = "\n".join(finding.text for finding in collect_disclosures(summary).affecting)
    assert summary["source"]["extraction_left_out"] > 0
    assert "files-scanned" not in {check["id"] for check in failure_checks(summary)}
    assert "출력 드라이브의 남은 공간이" in limits and "꺼내지 못했습니다" in limits
