"""The page a recipient of a submission bundle opens first."""

from __future__ import annotations

from collections.abc import Mapping

from ..report_document import meta_line
from ..report_html import render_report_html
from ..report_items import included_items
from ..report_markdown import markdown_code, markdown_text
from ..report_sections import bullets, hash_section, summary_table, table
from .constants import BUNDLE_CONTENT_NOTE, BUNDLE_MEMBERS

_TITLE = "Rapid 검토 번들"
_VERIFY = (
    "받은 ZIP 파일을 풀지 말고 `rapidtriage verify 번들.zip`을 실행하면 `rapidtriage-bundle-manifest.json`에 기록된 파일별 해시와"
    " 해시 체인을 다시 계산합니다. ZIP 전체의 SHA-256은 전달자에게 따로 받은 값과 비교하십시오. 서명이 없으므로 누가 만들었는지는 증명하지 않습니다."
)
_ORDER = (
    "보고서 초안을 읽습니다. 보고서는 설명 자료이며 원본 증거 확인을 대신하지 않습니다.",
    "아래 증거 목록의 해시를 제출 해시 목록과 비교합니다.",
    "증거 파일이 필요하면 분석 담당자에게 증거 사본을 요청하고, 받은 파일의 SHA-256을 아래 값과 비교합니다.",
)


def render_reviewer_html(manifest: Mapping[str, object], run_summary: Mapping[str, object]) -> str:
    items = included_items(manifest, run_summary)
    listed = [*summary_table(items, "4"), *hash_section(items, "4")] if items else ["선택한 증거가 없습니다.", ""]
    lines = [
        meta_line(title=_TITLE, case_number="", report_id=""),
        "",
        f"# {_TITLE}",
        "",
        BUNDLE_CONTENT_NOTE,
        "",
        "## 1. 검토 순서",
        "",
        *bullets(_ORDER),
        "## 2. 들어 있는 파일",
        "",
        *table(("파일", "내용"), [[markdown_code(name), markdown_text(text)] for name, text in BUNDLE_MEMBERS]),
        "## 3. 무결성 확인",
        "",
        _VERIFY,
        "",
        "## 4. 선택한 증거",
        "",
        *listed,
    ]
    return render_report_html("\n".join(lines))
