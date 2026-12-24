"""The reviewer HTML page of a submission bundle."""

from __future__ import annotations

import html
from collections.abc import Mapping

from ..case_report import report_export_csp
from ..evidence_text import visible_direction
from ..report_text import REVIEW_LABELS, event_text, label
from .constants import BUNDLE_CONTENT_NOTE, BUNDLE_MEMBERS

PREVIEW_CARD_LIMIT = 6


def render_reviewer_html(
    manifest: Mapping[str, object],
    selected: Mapping[str, object],
    report_markdown: str,
) -> str:
    items = selected.get("items") if isinstance(selected.get("items"), list) else []
    manifest_summary = manifest.get("summary") if isinstance(manifest.get("summary"), Mapping) else {}
    status_counts = count_review_statuses(items)
    selected_preview = build_selected_preview(items)
    rows = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        hashes = item.get("hashes") if isinstance(item.get("hashes"), Mapping) else {}
        review = item.get("review") if isinstance(item.get("review"), Mapping) else {}
        tags = item.get("tags") if isinstance(item.get("tags"), list) else []
        rows.append(
            "<tr>"
            f"<td>{escape(item.get('bookmark_id', ''))}</td>"
            f"<td>{escape(event_text(item.get('summary', '')))}<br><small>{escape(item.get('path', ''))}</small><br><small>태그: {escape(', '.join(str(tag) for tag in tags) or '없음')}</small></td>"
            f"<td>{escape(label(REVIEW_LABELS, review.get('status') or 'unreviewed'))}<br><small>{escape(item.get('note', ''))}</small></td>"
            f"<td><code>{escape(hashes.get('sha256', ''))}</code></td>"
            "</tr>"
        )
    return "\n".join(
        [
            "<!doctype html>",
            '<html lang="ko">',
            "<head>",
            '<meta charset="utf-8" />',
            '<meta name="viewport" content="width=device-width, initial-scale=1" />',
            '<meta name="referrer" content="no-referrer" />',
            f'<meta http-equiv="Content-Security-Policy" content="{escape(report_export_csp())}" />',
            "<title>Rapid 검토 번들</title>",
            "<style>",
            "body{font-family:'Malgun Gothic','Apple SD Gothic Neo','Noto Sans KR',sans-serif;margin:32px;background:#f7f2ea;color:#1f2528}",
            "main{max-width:1100px;margin:auto;background:white;border:1px solid #ddd0bf;border-radius:12px;padding:24px}",
            "table{width:100%;border-collapse:collapse;margin:16px 0}th,td{border-bottom:1px solid #eee;padding:10px;text-align:left;vertical-align:top}",
            "code,pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f8f5ef;padding:2px 4px;border-radius:4px}",
            ".metric{display:inline-block;margin:4px 10px 4px 0;padding:8px 10px;border:1px solid #ddd0bf;border-radius:999px;font-weight:bold}",
            ".preview{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin:16px 0}.card{border:1px solid #eee0cf;border-radius:10px;padding:12px;background:#fffaf2}.card small{color:#64706a}",
            "</style>",
            "</head>",
            "<body><main>",
            "<h1>Rapid 검토 번들</h1>",
            f"<p><strong>{escape(BUNDLE_CONTENT_NOTE)}</strong></p>",
            "<p><strong>무결성 확인:</strong> 받은 ZIP 파일을 그대로 두고 <code>rapidtriage verify 번들.zip</code>을 실행하면 "
            "<code>rapidtriage-bundle-manifest.json</code>에 기록된 파일별 해시와 해시 체인을 다시 계산합니다. "
            "ZIP 전체의 SHA-256은 전달자에게 따로 받은 값과 비교하십시오. 서명이 없으므로 누가 만들었는지는 증명하지 않습니다.</p>",
            f"<span class=\"metric\">사건: {escape(manifest.get('case_id', ''))}</span>",
            f"<span class=\"metric\">해시한 증거: {escape(manifest_summary.get('hashed_item_count', 0))}</span>",
            f"<span class=\"metric\">제외: {escape(manifest_summary.get('skipped_count', 0))}</span>",
            f"<span class=\"metric\">관련 있음: {escape(status_counts.get('relevant', 0))}</span>",
            f"<span class=\"metric\">재검토: {escape(status_counts.get('needs-review', 0))}</span>",
            "<h2>들어 있는 파일</h2>",
            "<table><thead><tr><th>파일</th><th>내용</th></tr></thead><tbody>",
            *(f"<tr><td><code>{escape(name)}</code></td><td>{escape(text)}</td></tr>" for name, text in BUNDLE_MEMBERS),
            "</tbody></table>",
            "<h2>검토 순서</h2>",
            "<ul>",
            "<li>아래 선택 증거 목록을 먼저 보고, 각 행의 해시를 제출 해시 목록과 비교하십시오.</li>",
            "<li>보고서 초안은 설명 자료입니다. 원본 증거 확인을 대신하지 않습니다.</li>",
            "<li>증거 파일이 필요하면 분석 담당자에게 증거 사본을 요청하고, 받은 파일의 SHA-256을 아래 값과 비교하십시오.</li>",
            "</ul>",
            "<h2>미리 보기</h2>",
            *(
                [f"<p>전체 {len(items)}건 중 처음 {PREVIEW_CARD_LIMIT}건입니다. 모든 항목은 아래 선택 증거 표에 있습니다.</p>"]
                if len(items) > PREVIEW_CARD_LIMIT
                else []
            ),
            '<section class="preview">',
            selected_preview or '<article class="card">선택한 증거가 없습니다.</article>',
            "</section>",
            "<h2>선택 증거</h2>",
            "<table><thead><tr><th>북마크</th><th>증거</th><th>검토 상태·메모</th><th>SHA-256</th></tr></thead><tbody>",
            "\n".join(rows) if rows else '<tr><td colspan="4">선택한 증거가 없습니다.</td></tr>',
            "</tbody></table>",
            "<h2>보고서 초안</h2>",
            f"<pre>{escape(report_markdown)}</pre>",
            "</main></body></html>",
        ]
    )


def escape(value: object) -> str:
    return html.escape("" if value is None else visible_direction(str(value)), quote=True)


def count_review_statuses(items: object) -> dict[str, int]:
    counts: dict[str, int] = {}
    if not isinstance(items, list):
        return counts
    for item in items:
        if not isinstance(item, Mapping):
            continue
        review = item.get("review") if isinstance(item.get("review"), Mapping) else {}
        status = str(review.get("status") or "unreviewed")
        counts[status] = counts.get(status, 0) + 1
    return counts


def build_selected_preview(items: object, *, limit: int = PREVIEW_CARD_LIMIT) -> str:
    if not isinstance(items, list):
        return ""
    cards: list[str] = []
    for item in items[:limit]:
        if not isinstance(item, Mapping):
            continue
        review = item.get("review") if isinstance(item.get("review"), Mapping) else {}
        hashes = item.get("hashes") if isinstance(item.get("hashes"), Mapping) else {}
        sha256 = str(hashes.get("sha256") or "")
        cards.append(
            "<article class=\"card\">"
            f"<strong>{escape(event_text(item.get('summary') or item.get('bookmark_id') or '증거'))}</strong><br>"
            f"<small>{escape(item.get('path', ''))}</small><br>"
            f"<span>상태: {escape(label(REVIEW_LABELS, review.get('status') or 'unreviewed'))}</span><br>"
            f"<span>SHA256: <code>{escape(sha256[:24] + ('...' if len(sha256) > 24 else ''))}</code></span>"
            "</article>"
        )
    return "\n".join(cards)
