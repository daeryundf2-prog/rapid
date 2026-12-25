"""Review state of the hits on one case search page: counts and the review queue."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence

from .values import normalize_review_priority


def _review_queue_row(position: int, match: Mapping[str, object]) -> dict[str, object]:
    review = match.get("review") if isinstance(match.get("review"), Mapping) else {}
    status = str(review.get("status") or "unreviewed")
    verification = str(review.get("verification_status") or "unverified")
    assignee = str(review.get("assignee") or "")
    return {
        "queue_position": position,
        "target_type": str(match.get("target_type") or ""),
        "target_id": str(match.get("target_id") or ""),
        "citation_id": str(match.get("citation_id") or review.get("citation_id") or ""),
        "title": str(match.get("title") or match.get("path") or ""),
        "source": str(match.get("source") or "unknown"),
        "status": status,
        "verification_status": verification,
        "assignee": assignee,
        "priority": normalize_review_priority(str(review.get("priority") or "normal")),
        "due_at": str(review.get("due_at") or ""),
        "include_in_report": bool(review.get("include_in_report")),
        "review_action": review_queue_action(status=status, verification_status=verification, assignee=assignee),
        "source_viewer_locator": build_review_queue_source_viewer_locator(match, review),
    }


def build_case_search_review_workflow_summary(
    matches: Sequence[Mapping[str, object]],
    *,
    review_status_filter: str | None = None,
    verification_status_filter: str | None = None,
) -> dict[str, object]:
    review_queue = [_review_queue_row(position, match) for position, match in enumerate(matches, start=1)]
    status_counts = dict(Counter(row["status"] for row in review_queue))
    verification_counts = dict(Counter(row["verification_status"] for row in review_queue))
    assignee_counts = dict(Counter(row["assignee"] for row in review_queue if row["assignee"]))
    priority_counts = dict(Counter(row["priority"] for row in review_queue))
    assigned_count = sum(assignee_counts.values())
    unassigned_count = len(review_queue) - assigned_count
    report_candidate_count = sum(1 for row in review_queue if row["include_in_report"])
    return {
        "profile_version": "case-search-review-workflow-summary-v1",
        "match_count": len(matches),
        "status_counts": dict(sorted(status_counts.items())),
        "verification_status_counts": dict(sorted(verification_counts.items())),
        "assignee_counts": dict(sorted(assignee_counts.items())),
        "priority_counts": dict(sorted(priority_counts.items())),
        "assigned_count": assigned_count,
        "unassigned_count": unassigned_count,
        "report_candidate_count": report_candidate_count,
        "review_queue": review_queue[:100],
        "review_queue_count": len(review_queue),
        "review_queue_truncated": len(review_queue) > 100,
        "filters": {
            "review_status": review_status_filter or "",
            "verification_status": verification_status_filter or "",
        },
    }


def build_review_queue_source_viewer_locator(match: Mapping[str, object], review: Mapping[str, object]) -> dict[str, object]:
    metadata = match.get("metadata") if isinstance(match.get("metadata"), Mapping) else {}
    upstream_locator = (
        dict(metadata.get("source_viewer_locator")) if isinstance(metadata.get("source_viewer_locator"), Mapping) else {}
    )
    return {
        "viewer": "case-review-source",
        "source": str(match.get("source") or "unknown"),
        "target_type": str(match.get("target_type") or ""),
        "target_id": str(match.get("target_id") or ""),
        "citation_id": str(match.get("citation_id") or ""),
        "review_citation_id": str(review.get("citation_id") or ""),
        "path": str(match.get("path") or metadata.get("source_path") or ""),
        "kind": str(match.get("kind") or metadata.get("kind") or ""),
        "title": str(match.get("title") or match.get("path") or ""),
        "source_record": {
            "row_id": metadata.get("row_id") if metadata.get("row_id") is not None else match.get("target_id"),
            "line": metadata.get("line") if metadata.get("line") is not None else "",
            "table": str(metadata.get("table") or ""),
            "record_offset": metadata.get("record_offset") if metadata.get("record_offset") is not None else "",
            "source_index": metadata.get("source_index") if metadata.get("source_index") is not None else "",
        },
        "upstream_source_viewer_locator": upstream_locator,
        "parser_manifest_hashes": dict(metadata.get("parser_manifest_hashes"))
        if isinstance(metadata.get("parser_manifest_hashes"), Mapping)
        else {},
        "open_action": "open-source-and-verify-before-report",
    }


def review_queue_action(*, status: str, verification_status: str, assignee: str) -> str:
    if status == "unreviewed":
        return "assign-reviewer-and-open-source"
    if verification_status in {"unverified", ""}:
        return "verify-source-before-report"
    if not assignee:
        return "assign-owner-for-follow-up"
    return "ready-for-lead-review" if verification_status == "verified" else "continue-review"
