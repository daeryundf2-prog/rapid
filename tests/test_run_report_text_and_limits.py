"""Run report markdown: evidence text stays in its field and shortened lists say how much they leave out."""

from __future__ import annotations

from rapidtriage.core.reporting import (
    build_run_report_context,
    render_run_markdown_report,
)

FORGED = "a`b\n## Forged\n- forged"


def _report(count: int, text: str = "x") -> str:
    summary = {
        "mode": "fraud", "root": "r", "scan_scope_root": "r", "generated_at": "t", "output_dir": "o", "outputs": {}, "steps": [],
        "profile": {"description": "d", "keywords": [], "docs_extract_kinds": [], "file_extract_categories": [], "file_scan_categories": []},
        "summary": dict.fromkeys(
            ("document_candidate_count", "document_match_count", "scanned_file_count", "file_candidate_count", "docs_extracted_count",
             "files_extracted_count", "preferred_location_candidate_count"), 0,
        ) | {"document_match_count": count, "timeline_event_count": count},
        "highlights": {"recent_file_candidates": [{"path": text, "categories": [], "size": 1}]},
        "ioc_hits": [{"type": "url", "value": text, "rule_id": "R"}] * count,
    }
    context = build_run_report_context(
        summary,
        docs_payload={"results": [{"path": text, "kind": "pdf", "matched_keywords": [text], "preview": text}] * count},
        files_payload={"candidates": [{"path": text, "categories": ["c"]}]},
        docs_extract_payload={"summary": {}, "entries": [{"original_path": text}] * count, "skipped": [{"original_path": text, "reason": text}] * count},
        artifact_payloads={"browser": {"summary": {"artifact_count": count}, "artifacts": [{"artifact_type": "t", "path": text, "provider": "p", "supported": True}] * count}},
        timeline_payload={"events": [{"timestamp": "2026-01-01T00:00:00Z", "timezone": "UTC", "source": "fs", "event_type": "m", "path": text, "summary": text}] * count},
        indicators_payload={"indicators": [{"type": "url", "value": text, "count": 1}] * count},
    )
    return render_run_markdown_report(context)


def _section(markdown: str, heading: str) -> str:
    return markdown.split(f"{heading}\n", 1)[1].split("\n## ", 1)[0]


def test_evidence_text_adds_no_line_of_its_own() -> None:
    clean, forged = _report(1).split("\n"), _report(1, FORGED).split("\n")

    assert len(forged) == len(clean)
    assert "## Forged" not in forged


def test_every_shortened_list_says_how_many_rows_it_leaves_out() -> None:
    markdown = _report(25)

    for heading, left_out in {
        "## IOC hits": 15, "## Indicator pivots": 10, "## 관련 문서 / Related documents": 15, "## Artifact summary": 15,
        "## Timeline": 5, "### Docs extract": 15,
    }.items():
        assert f"… 외 {left_out}건(전체 25건은" in _section(markdown, heading), heading


def test_complete_lists_claim_no_omission() -> None:
    assert "… 외" not in _report(2)
