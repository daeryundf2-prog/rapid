"""The case report: one Markdown content model for every template, and its HTML, DOCX and PDF exports.

The order is the reader's: what was examined, what was found, what the result does not prove, the examiner's
opinion. How the run worked, every hash and the places on the examiner's computer come after that.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from .audit import compute_sha256, staged_files
from .evidence_text import plain_text
from .report_disclosures import RunDisclosures, collect_disclosures
from .report_document import DEFAULT_TITLE, image_data_line, meta_line
from .report_docx import write_report_docx
from .report_evidence import evidence_facts
from .report_html import render_report_html, report_export_csp
from .report_items import ReportItem, included_items
from .report_markdown import (
    markdown_code,
    markdown_line,
    markdown_lines,
    markdown_prose,
    markdown_text,
)
from .report_pdf import render_report_pdf
from .report_run_record import IMAGE_SOURCE_TYPES, engine_table, mapping, rows
from .report_sections import (
    Fact,
    bullets,
    disclosure_section,
    evidence_limits,
    fact_table,
    hash_section,
    item_blocks,
    key_limits,
    limits_section,
    location_section,
    output_path,
    review_facts,
    reviewed_pivots,
    settings_facts,
    skipped_items,
    step_count,
    step_table,
    summary_table,
    table,
    time_sentence,
    tool_section,
)
from .report_text import step_label
from .report_times import korean_date
from .reported_files import REPORTED_FILES_TEXT
from .source_handling import acquisition_facts

CASE_REPORT_EXPORTS = {
    "md": "rapidtriage-case-report.md",
    "html": "rapidtriage-case-report.html",
    "docx": "rapidtriage-case-report.docx",
    "pdf": "rapidtriage-case-report.pdf",
    "xlsx": "rapidtriage-case-report.xlsx",
    "manifest": "rapidtriage-case-report.exports.json",
}
RUN_FOLDER_FILES = (
    (CASE_REPORT_EXPORTS["xlsx"], f"{REPORTED_FILES_TEXT}(Excel)"),
    ("rapidtriage-case.db", "판정·메모 기록"),
    ("rapidtriage-case.json", "명령줄에서 만든 북마크 기록"),
    ("rapidtriage-submission-manifest.json", "제출 증거 해시 목록"),
    ("rapidtriage-submission-manifest.audit.json", "제출 증거 해시 목록을 만든 기록"),
    ("rapidtriage-run-report.md", "자동 분석 보고서"),
)
RUN_FOLDER_NOTE = "아래 파일은 처리 결과 폴더에 있으며 이 보고서에 들어 있지 않습니다. 함께 제출하려면 따로 첨부해야 합니다."

EXPERT_TEMPLATE = "korean-expert"
DEFAULT_TEMPLATE = "legal-handoff"
TEMPLATES = {
    "executive-summary": ("요약 보고서", "보고서에 넣기로 한 항목의 핵심과 한계만 담습니다. 세부 값과 본문 일부는 뺍니다."),
    DEFAULT_TEMPLATE: ("법률 검토용", "항목마다 위치, 시각, 세부 값, 본문 일부, 판정을 담습니다."),
    "technical-appendix": ("기술 부록 포함", "법률 검토용 내용에 처리 설정, 엔진, 단계별 산출물을 더합니다."),
    "hash-only": ("해시 목록", "제출할 파일의 해시와 처리 기록만 담습니다. 판정과 메모는 싣지 않습니다."),
    EXPERT_TEMPLATE: ("감정서 초안", "감정 사항, 감정물, 감정 방법, 감정 결과, 한계를 감정서 순서로 담습니다."),
}
REVIEW_DRAFT_LIMIT = "검토용 초안입니다. 내용과 시각, 해시를 확인하고 고친 뒤 제출하세요."
EXPERT_LIMITS = (
    "감정인이 검토하고 서명하기 전에는 감정서로서 효력이 없는 초안입니다.",
    "압수·인계 과정과 봉인은 처리 기록에 없으므로 감정인이 확인해 적어야 합니다. 쓰기방지 장치는 수집 기록에 있을 때만 적습니다.",
    "다른 도구와 대조한 결과는 들어 있지 않습니다.",
)
OPINION_HINT = "> {}이 확인한 내용과 의견을 적는 곳입니다."
# WHY: names the tool itself gives an unnamed case or run; as a verdict author or case number they would mislead a reader.
_TOOL_NAME = re.compile(r"(?:rapidtriage[- ](?:case|run)\b.*|처리 작업 .+|run-.+|local-user|web-ui)", re.IGNORECASE)


def checked_template(value: str) -> str:
    if value not in TEMPLATES:
        raise ValueError(f"알 수 없는 보고서 양식입니다 ({value})")
    return value


def report_templates() -> list[dict[str, object]]:
    """The report templates an examiner can pick, each with what it holds and its limits."""
    return [
        {"id": template, "name": name, "scope": scope, "limits": list(EXPERT_LIMITS) if template == EXPERT_TEMPLATE else [REVIEW_DRAFT_LIMIT]}
        for template, (name, scope) in TEMPLATES.items()
    ]


def build_case_report_markdown(
    *,
    run_summary: Mapping[str, object],
    case_payload: Mapping[str, object],
    submission_manifest: Mapping[str, object],
    metadata: Mapping[str, object] | None = None,
    run_audit: Mapping[str, object] | None = None,
    intake_evidence: Mapping[str, object] | None = None,
    acquisitions: Sequence[Mapping[str, object]] = (),
    attachments: Sequence[tuple[str, str]] = RUN_FOLDER_FILES,
    attachments_note: str = RUN_FOLDER_NOTE,
    items: list[ReportItem] | None = None,
    attachment_hashes: Mapping[str, str] | None = None,
) -> str:
    """The report of one run in the template named by ``metadata``.

    ``run_audit`` (:func:`~rapidtriage.core.report_run_record.load_run_audit`) names the tool build,
    engines and source hashes; ``intake_evidence`` is the registered evidence of the case with the result
    of its hash check; ``acquisitions`` are its acquisition records. ``attachments`` lists the files delivered or kept beside the report,
    ``attachments_note`` where; ``attachment_hashes`` holds the SHA-256 of those written with it, by name. ``items``: the
    included items (:func:`template_items`) when the caller has them."""
    metadata = metadata or {}
    template = checked_template(str(metadata.get("template", DEFAULT_TEMPLATE)))
    report = _CaseReport(
        template=template,
        run_summary=run_summary,
        case_payload=case_payload,
        manifest=submission_manifest,
        metadata=metadata,
        run_audit=run_audit,
        intake=intake_evidence,
        acquisitions=acquisitions,
        attachments=attachments,
        attachments_note=attachments_note,
        items=items,
        attachment_hashes=attachment_hashes or {},
    )
    return report.markdown()


def template_items(manifest: Mapping[str, object], run_summary: Mapping[str, object], template: object) -> list[ReportItem]:
    """The included items, with their pictures when ``template`` shows them."""
    return included_items(manifest, run_summary, pictures=template not in ("executive-summary", "hash-only"))


class _CaseReport:
    def __init__(
        self,
        *,
        template: str,
        run_summary: Mapping[str, object],
        case_payload: Mapping[str, object],
        manifest: Mapping[str, object],
        metadata: Mapping[str, object],
        run_audit: Mapping[str, object] | None,
        intake: Mapping[str, object] | None,
        acquisitions: Sequence[Mapping[str, object]],
        attachments: Sequence[tuple[str, str]],
        attachments_note: str,
        items: list[ReportItem] | None,
        attachment_hashes: Mapping[str, str],
    ) -> None:
        self.template = template
        self.summary = run_summary
        self.case = case_payload
        self.manifest = manifest
        self.metadata = metadata
        self.audit = run_audit
        self.intake = intake
        self.acquisition_facts = acquisition_facts(acquisitions)
        self.write_blocker = any(item.get("write_blocker") for item in acquisitions)
        folder = Path(str(run_summary.get("output_dir") or ""))
        here = attachments is RUN_FOLDER_FILES and run_summary.get("output_dir") and folder.is_dir()
        self.attachments = [row for row in attachments if row[0] in attachment_hashes or (folder / row[0]).is_file()] if here else attachments
        self.attachment_hashes = attachment_hashes
        self.attachments_note = attachments_note
        self.items = template_items(manifest, run_summary, template) if items is None else items
        self.disclosures: RunDisclosures = collect_disclosures(run_summary, for_report=True)
        self.limits = [*evidence_limits(case_payload, run_summary), *key_limits(self.disclosures, self.items, run_summary, run_audit)]
        self.pictures: list[bytes] = []

    def markdown(self) -> str:
        # WHY: provenance: the files of a report in several formats share one number, and any other content has another; the day it is written is no content.
        number = f"R-{hashlib.sha256(self._written('', '').encode('utf-8')).hexdigest()[:12].upper()}"
        return self._written(number, korean_date(self.manifest.get("generated_at")))

    def _written(self, number: str, day: str) -> str:
        self.pictures = []
        chapters, appendices = self._chapters(), self._appendices(final=bool(number))
        title = self._given("title") or (_own_name(self.case.get("title"))) or DEFAULT_TITLE
        case_number = self._case_number()
        lines = [meta_line(title="감정서" if self.template == EXPERT_TEMPLATE else title, case_number=case_number, report_id=number), ""]
        lines += [f"# {'감 정 서' if self.template == EXPERT_TEMPLATE else markdown_line(title)}", ""]
        lines += fact_table(self._cover(title, case_number, number, day), blanks=True)
        if self.template == EXPERT_TEMPLATE:
            lines += ["> 감정인이 검토하고 서명하기 전의 초안이며, 그 전에는 감정서로서 효력이 없습니다.", ""]
        for place, (heading, body) in enumerate(chapters, start=1):
            lines += [f"## {place}. {heading}", "", *body]
        for place, (heading, body) in enumerate(appendices, start=1):
            lines += [f"## 부록 {place}. {heading}", "", *body]
        lines += [image_data_line(place, picture) for place, picture in enumerate(self.pictures, start=1)]
        return "\n".join(lines).rstrip("\n") + "\n"

    def _given(self, key: str) -> str:
        return str(self.metadata.get(key) or "").strip()

    def _case_number(self) -> str:
        return _own_name(self._given("case_number")) or _own_name(self.case.get("case_id"))

    def _examiner(self) -> str:
        """The examiner the request names, else whoever reviewed the included items."""
        reviewers = dict.fromkeys(_own_name(item.reviewer) for item in self.items if item.reviewer)
        return _own_name(self._given("investigator")) or ", ".join(name for name in reviewers if name)

    def _cover(self, title: str, case_number: str, number: str, day: str) -> list[Fact]:
        expert = self.template == EXPERT_TEMPLATE
        scope = self._given("scope")
        name = title if title != DEFAULT_TITLE else self._given("case_name")
        return [
            ("사건번호", markdown_text(case_number)),
            *([("사건명", markdown_text(name if name != case_number else ""))] if expert else []),
            ("감정인" if expert else "분석관", markdown_text(self._examiner())),
            ("감정 기관" if expert else "소속 기관", markdown_text(self._given("organization"))),
            ("의뢰인", markdown_text(self._given("requester"))),
            ("작성일", day),
            ("보고서 번호", number),
            *([("의뢰 내용", markdown_lines(scope))] if scope and not expert else []),
        ]

    def _chapters(self) -> list[tuple[str, list[str]]]:
        evidence = fact_table([*evidence_facts(self.summary, self.audit, self.intake), *self.acquisition_facts])
        limits = limits_section(self.limits, self.disclosures, appendix="부록 3")
        opinion = markdown_prose(self._given("conclusion")) or OPINION_HINT.format("감정인" if self.template == EXPERT_TEMPLATE else "분석관")
        if self.template == "hash-only":
            return [("분석 대상", evidence), ("파일 해시", [*hash_section(self.items, "2"), *skipped_items(self.manifest)]), ("한계", limits)]
        if self.template != EXPERT_TEMPLATE:
            return [
                ("분석 대상", evidence),
                ("확인한 내용", self._findings("2")),
                ("한계", limits),
                ("결론 및 의견", [opinion, ""]),
            ]
        scope = markdown_prose(self._given("scope")) or "> 의뢰 기관이 감정을 요청한 사항을 적는 곳입니다."
        return [
            ("감정 사항", [scope, ""]),
            ("감정물", evidence),
            ("감정 방법", self._method()),
            ("감정 결과", self._findings("4")),
            ("한계", limits),
            ("감정 의견", [opinion, "", *fact_table([("감정일", ""), ("감정인 서명", "")], blanks=True)]),
        ]

    def _findings(self, number: str) -> list[str]:
        if not self.items:
            return ["보고서에 넣기로 표시한 항목이 없습니다.", "", *skipped_items(self.manifest)]
        count = mapping(self.case.get("summary")).get("bookmark_count")
        chosen = f"표시한 {count:,}건 가운데 " if isinstance(count, int) and count > len(self.items) else ""
        intro = f"{chosen or '보고서에 넣기로 한 항목은 '}{len(self.items):,}건{'을 보고서에 담았습니다' if chosen else '입니다'}. {time_sentence(self.items)}".strip()
        detail = {"executive-summary": "brief", "technical-appendix": "technical"}.get(self.template, "full")
        blocks, pictures = item_blocks(self.items, number, detail=detail)
        self.pictures += pictures
        return [intro, "", *summary_table(self.items, number), *blocks, *skipped_items(self.manifest)]

    def _method(self) -> list[str]:
        """How the evidence was read, as far as the run recorded it."""
        source = mapping(self.summary.get("source"))
        kind = str(source.get("type") or "")
        if kind in IMAGE_SOURCE_TYPES:
            read = f"{IMAGE_SOURCE_TYPES[kind]}에서 파일을 추출하고, 추출한 사본을 분석한 것으로 기록되어 있습니다."
        elif kind:
            read = "입력한 폴더를 직접 읽어 분석한 것으로 기록되어 있습니다. 이 폴더가 원본인지 사본인지는 기록에 없습니다."
        else:
            read = "원본을 직접 읽었는지 사본을 분석했는지 기록이 없습니다."
        read_only = mapping(self.summary.get("safety")).get("read_only")
        option = {True: "켜고", False: "켜지 않고"}.get(read_only if isinstance(read_only, bool) else None)
        return bullets(
            (
                read,
                f"프로그램의 읽기 전용 실행 옵션은 {option} 실행했습니다." if option else "읽기 전용 실행 옵션의 기록은 없습니다.",
                "처리한 뒤 원본의 해시를 다시 계산해 비교한 기록은 없습니다.",
                "수집 기록에 적힌 쓰기방지 장치는 제2장에 있습니다." if self.write_blocker else "",
                f"{'인계' if self.write_blocker else '쓰기방지 장치 사용, 인계'}·인수 일시와 담당자, 봉인 상태는 처리 기록에 없으므로 감정인이 확인해 적어야 합니다.",
                "사용한 프로그램과 처리 단계는 부록 1과 부록 2에 있습니다.",
            )
        )

    def _appendices(self, *, final: bool) -> list[tuple[str, list[str]]]:
        technical = self.template == "technical-appendix"
        # WHY: provenance: a workbook records when it was written, so its hash is no content of the report number.
        hashes = self.attachment_hashes if final else {}
        attachments = [(name, f"{text}, SHA-256 {hashes[name]}" if name in hashes else text) for name, text in self.attachments]
        record = [*step_table(self.summary, self.disclosures), "### 검토 현황", "", *fact_table(review_facts(self.case, self.manifest))]
        appendices = [
            ("처리 기록", [*record, *([] if self.template == "hash-only" else reviewed_pivots(self.manifest))]),
            ("분석 프로그램", [*tool_section(self.summary, self.audit), *([*engine_table(self.audit), ""] if technical else [])]),
            ("그 밖의 처리 한계", disclosure_section(self.disclosures, self.audit, limits=self.limits)),
        ]
        if self.template != "hash-only":
            appendices.append(("증거 파일과 해시", hash_section(self.items, "4" if self.template == EXPERT_TEMPLATE else "2")))
        if technical:
            appendices.append(("처리 설정", fact_table(settings_facts(self.summary))))
        if self.template == EXPERT_TEMPLATE:
            appendices.append(("법적 요건별 확인 사항", self._legal_table()))
        appendices.append(("파일 위치", [*location_section(self.summary, self.audit, attachments, self.attachments_note, self.intake), *(self._outputs() if technical else [])]))
        return appendices

    def _outputs(self) -> list[str]:
        """The output file of every step that recorded something, relative to the result folder named above."""
        body = [
            [markdown_text(step_label(step.get("name"))), markdown_code(output_path(self.summary, step["output"]))]
            for step in rows(self.summary.get("steps"))
            if step.get("output") and step_count(step)
        ]
        if not body:
            return []
        note = "처리 결과 폴더 안의 위치입니다. 기록이 없던 단계도 같은 폴더에 빈 결과 파일이 있습니다."
        return ["### 단계별 산출물", "", note, "", *table(("단계", "파일"), body)]

    def _legal_table(self) -> list[str]:
        include_all = mapping(self.manifest.get("options")).get("include_all")
        selection = {
            False: "보고서에 넣기로 표시한 항목만 해시 목록에 담았습니다.",
            True: "표시하지 않은 항목도 해시 목록에 담겨 있습니다.",
        }.get(include_all if isinstance(include_all, bool) else None, "해시 목록에 담을 항목을 고른 기준의 기록이 없습니다.")
        identity = (
            "제출 파일의 SHA-256을 부록 4에 적었습니다. 압수 당시 해시와 같은지는 따로 대조해야 합니다."
            if self.items
            else "적을 증거 해시가 없어 이 문서로 동일성을 확인할 수 없습니다."
        )
        body = [
            ("동일성·무결성", identity),
            ("적법 절차", "영장·동의서와 수집 절차의 적법성은 처리 기록에 없으므로 따로 확인해야 합니다."),
            ("개인정보", f"{selection} 분석 환경의 외부 전송 여부는 처리 기록에 없으므로 따로 적어야 합니다."),
            ("재현 가능성", "처리 단계는 부록 1, 프로그램과 엔진은 부록 2에 적었습니다."),
        ]
        return table(("요건", "이 감정의 기록"), [[markdown_text(cell) for cell in row] for row in body])


def _own_name(value: object) -> str:
    """``value`` when a person chose it; empty for a name the tool filled in."""
    text = str(value or "").strip()
    return "" if _TOOL_NAME.fullmatch(text) else text


def write_case_report_exports(
    markdown: str, markdown_path: Path, *, generated_by: str | None = None, file_list: bytes | None = None
) -> dict[str, str]:
    """Write markdown plus portable HTML, DOCX, PDF, and hash manifest variants, and ``file_list`` (XLSX) beside them.

    ``generated_by`` (the web server's actor) is recorded in the hash manifest."""
    paths = case_report_export_paths(markdown_path)
    if file_list is None:
        del paths["xlsx"]
    with staged_files([*paths.values()]) as (*staged, staged_manifest):
        written = dict(zip(paths, staged, strict=False))
        for variant, path in written.items():
            if variant == "xlsx":
                path.write_bytes(file_list or b"")
            else:
                write_case_report_variant(markdown, path, variant)
        manifest = build_case_report_export_manifest(paths, written)
        if generated_by:
            manifest["generated_by"] = generated_by
        text = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
        staged_manifest.write_bytes(text.encode("utf-8", "backslashreplace"))
    return {key: str(path) for key, path in paths.items()}


def write_case_report_variant(markdown: str, path: Path, variant: str) -> None:
    """Write one format; the same markdown gives the same bytes on every system (line ends are LF)."""
    markdown = plain_text(markdown)
    if variant == "md":
        path.write_bytes(markdown.encode("utf-8"))
    elif variant == "html":
        path.write_bytes(render_report_html(markdown).encode("utf-8"))
    elif variant == "docx":
        write_report_docx(markdown, path)
    elif variant == "pdf":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(render_report_pdf(markdown))
    else:
        raise ValueError(f"Unsupported case report variant: {variant}")


def case_report_export_paths(markdown_path: Path) -> dict[str, Path]:
    """The path of each file of the report; the hash list of the others comes last."""
    return {variant: markdown_path.with_name(name) for variant, name in CASE_REPORT_EXPORTS.items()} | {"md": markdown_path}


def build_case_report_export_manifest(paths: Mapping[str, Path], written: Mapping[str, Path]) -> dict[str, object]:
    """Hash list of the ``written`` files under the ``paths`` they are published at."""
    files: dict[str, object] = {}
    for format_name, path in written.items():
        files[format_name] = {
            "path": str(paths[format_name]),
            "filename": path.name,
            "size": path.stat().st_size,
            "sha256": compute_sha256(path),
        }
    return {
        "command": "case-report.exports",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "formats": list(files),
        "security": {
            "html_escaped": True,
            "xml_escaped": True,
            "pdf_hex_encoded": True,
            "content_security_policy": report_export_csp(),
        },
        "files": files,
    }
