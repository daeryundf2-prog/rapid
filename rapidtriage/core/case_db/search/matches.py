"""What each search match shows: review mark, hit type, source reference and priority."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping

from ..helpers import optional_float, optional_int
from ..review import review_mark_to_dict, source_citation_package_hash
from ..row_links import RowLinks


def attach_review_marks(
    connection: sqlite3.Connection,
    case_id: str,
    matches: list[dict[str, object]],
) -> list[dict[str, object]]:
    if not matches:
        return matches
    links = RowLinks(connection)
    # WHY: a verdict names the evidence row by the id of the import it was made on; a later import has new ids.
    matches = [
        {**match, "target_id": links.named(str(match["target_type"]), str(match["target_id"]))}
        if match.get("target_type") and match.get("target_id") not in (None, "")
        else match
        for match in matches
    ]
    target_pairs = sorted(
        {
            (str(match.get("target_type") or ""), str(match.get("target_id") or ""))
            for match in matches
            if match.get("target_type") not in (None, "") and match.get("target_id") not in (None, "")
        }
    )
    rows: list[sqlite3.Row] = []
    for chunk_start in range(0, len(target_pairs), 300):
        chunk = target_pairs[chunk_start : chunk_start + 300]
        if not chunk:
            continue
        predicates = " OR ".join("(target_type = ? AND target_id = ?)" for _ in chunk)
        params: list[object] = [case_id]
        for target_type, target_id in chunk:
            params.extend([target_type, target_id])
        rows.extend(
            connection.execute(
                f"SELECT * FROM review_mark WHERE case_id = ? AND ({predicates})",
                params,
            ).fetchall()
        )
    review_by_target = {
        (str(row["target_type"]), str(row["target_id"])): review_mark_to_dict(row)
        for row in rows
    }
    output = []
    for match in matches:
        copied = dict(match)
        review = review_by_target.get((str(match.get("target_type")), str(match.get("target_id"))))
        if review is not None:
            copied["review"] = review
        else:
            copied["review"] = {
                "status": "unreviewed",
                "verification_status": "unverified",
                "include_in_report": False,
                "tags": [],
            }
        output.append(copied)
    return output


def enrich_case_search_matches(matches: list[dict[str, object]], keywords: list[str]) -> list[dict[str, object]]:
    enriched = []
    for index, match in enumerate(matches):
        copied = dict(match)
        copied["source_reference"] = build_source_reference(copied)
        copied["review_priority"] = build_review_priority(copied, keywords)
        copied["_result_order"] = index
        enriched.append(copied)
    enriched.sort(key=case_search_priority_sort_key)
    for match in enriched:
        match.pop("_result_order", None)
    return enriched


# What one case-search hit is (D26 #5): one EventLog record can match as its raw
# event row, the detection made from it, the parser summary and the timeline
# event, so "4 hits" is not "4 records". Matching is unchanged; ``hit_type``
# only names the row kind of each hit.
CASE_SEARCH_HIT_TYPE_LABELS = {
    "document": "문서 본문",
    "file": "파일 메타데이터",
    "artifact-record": "아티팩트 행",
    "detection": "탐지 규칙 결과",
    "summary": "파서 요약 행",
    "indicator": "지표 후보",
    "timeline-event": "타임라인 이벤트",
}


def case_search_hit_type(match: Mapping[str, object]) -> str:
    """``hit_type`` of a case-search match: its source table and, for artifact rows, the row kind."""
    source = str(match.get("source") or "")
    if source == "documents":
        return "document"
    if source == "files":
        return "file"
    if source == "timeline":
        return "timeline-event"
    if source == "indicators":
        return "indicator"
    kind = str(match.get("kind") or "")
    if kind.endswith("-detection"):
        return "detection"
    if kind.endswith("-summary"):
        return "summary"
    return "artifact-record"


def case_search_priority_sort_key(match: Mapping[str, object]) -> tuple[int, int]:
    priority = match.get("review_priority") if isinstance(match.get("review_priority"), Mapping) else {}
    score = optional_int(priority.get("score")) or 0
    order = optional_int(match.get("_result_order")) or 0
    return (-score, order)


def build_source_reference(match: Mapping[str, object]) -> dict[str, object]:
    metadata = match.get("metadata") if isinstance(match.get("metadata"), Mapping) else {}
    source_hashes = metadata.get("source_hashes") if isinstance(metadata.get("source_hashes"), Mapping) else {}
    record_hashes = metadata.get("record_hashes") if isinstance(metadata.get("record_hashes"), Mapping) else {}
    source_viewer_locator = (
        dict(metadata.get("source_viewer_locator")) if isinstance(metadata.get("source_viewer_locator"), Mapping) else {}
    )
    source_locator = dict(metadata.get("source_locator")) if isinstance(metadata.get("source_locator"), Mapping) else {}
    parser_manifest_hashes = (
        dict(metadata.get("parser_manifest_hashes")) if isinstance(metadata.get("parser_manifest_hashes"), Mapping) else {}
    )
    reference = {
        "citation_id": str(match.get("citation_id") or ""),
        "target_type": str(match.get("target_type") or ""),
        "target_id": str(match.get("target_id") or ""),
        "path": str(metadata.get("source_path") or match.get("path") or ""),
        "source_format": str(metadata.get("source_format") or ""),
        "parser": str(metadata.get("parser") or ""),
        "parser_version": str(metadata.get("parser_version") or ""),
        "parser_confidence": metadata.get("parser_confidence"),
        "source_index": metadata.get("source_index"),
        "record_offset": metadata.get("record_offset") or metadata.get("file_offset"),
        "source_hashes": dict(source_hashes),
        "record_hashes": dict(record_hashes),
        "source_viewer_locator": source_viewer_locator,
        "source_locator": source_locator or source_viewer_locator,
        "source_locator_hash": str(metadata.get("source_locator_hash") or ""),
        "row_citation_hash": str(metadata.get("row_citation_hash") or ""),
        "parser_manifest_hashes": parser_manifest_hashes,
        "evidence_strength": str(metadata.get("evidence_strength") or ""),
        "reportability": str(metadata.get("reportability") or ""),
        "coverage_status": str(metadata.get("coverage_status") or ""),
    }
    return {
        key: value
        for key, value in reference.items()
        if value not in (None, "", {}, [])
    }


def merge_source_citation_package_into_reference(
    source_reference: Mapping[str, object],
    package: Mapping[str, object],
) -> dict[str, object]:
    merged = dict(source_reference)
    if not package:
        return merged
    locator = package.get("source_locator") if isinstance(package.get("source_locator"), Mapping) else {}
    source_hashes = dict(merged.get("source_hashes")) if isinstance(merged.get("source_hashes"), Mapping) else {}
    source_sha256 = str(package.get("source_sha256") or "").strip()
    if source_sha256:
        source_hashes.setdefault("sha256", source_sha256)
    record_hashes = dict(merged.get("record_hashes")) if isinstance(merged.get("record_hashes"), Mapping) else {}
    snippet_sha256 = str(package.get("snippet_sha256") or "").strip()
    if snippet_sha256:
        record_hashes.setdefault("snippet_sha256", snippet_sha256)
    merged.update(
        {
            "source_citation_package_hash": source_citation_package_hash(package),
            "source_read_citation_id": str(package.get("citation_id") or ""),
            "source_read_citation_text": str(package.get("citation_text") or ""),
            "source_path_hash": str(package.get("source_path_hash") or ""),
            "source_locator": dict(locator),
            "parser": str(merged.get("parser") or "rapidtriage.source-read"),
            "parser_version": str(merged.get("parser_version") or package.get("profile_version") or "source-read-citation-package-v1"),
            "reportability": str(merged.get("reportability") or "review-lead-source-citation-package"),
        }
    )
    if source_hashes:
        merged["source_hashes"] = source_hashes
    if record_hashes:
        merged["record_hashes"] = record_hashes
    locator_field_map = {
        "record_offset": ("record_offset", "byte_offset", "offset"),
        "source_index": ("source_index", "archive_entry_index"),
        "line": ("line", "line_number"),
        "row_id": ("row_id", "rowid"),
        "table": ("table",),
    }
    for output_field, locator_fields in locator_field_map.items():
        if merged.get(output_field) not in (None, ""):
            continue
        for locator_field in locator_fields:
            if locator.get(locator_field) not in (None, ""):
                merged[output_field] = locator.get(locator_field)
                break
    return {
        key: value
        for key, value in merged.items()
        if value not in (None, "", {}, [])
    }


def build_review_priority(match: Mapping[str, object], keywords: list[str]) -> dict[str, object]:
    metadata = match.get("metadata") if isinstance(match.get("metadata"), Mapping) else {}
    source = str(match.get("source") or "")
    kind = str(match.get("kind") or "")
    title_preview = " ".join(str(match.get(key) or "") for key in ("title", "preview", "path")).lower()
    score = 0
    reasons: list[str] = []

    risk_score = optional_int(metadata.get("risk_score"))
    if risk_score:
        score += min(100, risk_score)
        reasons.append(f"parser risk score {risk_score}")
    risk_flags = metadata.get("risk_flags") if isinstance(metadata.get("risk_flags"), list) else []
    if risk_flags:
        score += min(30, len(risk_flags) * 10)
        reasons.append(f"{len(risk_flags)} risk flag(s)")
    matched_rules = metadata.get("matched_rules") if isinstance(metadata.get("matched_rules"), list) else []
    if matched_rules:
        score += min(30, len(matched_rules) * 15)
        reasons.append(f"{len(matched_rules)} matched rule(s)")
    if source == "indicators":
        score += 25
        reasons.append("IOC/indicator pivot")
    if source == "artifacts" and any(token in kind for token in ("eventlog", "powershell", "wmi", "prefetch", "registry-run", "rdp")):
        score += 20
        reasons.append("high-value Windows artifact")
    if source == "artifacts" and kind.startswith("synthetic-media"):
        synthetic_score = optional_float(metadata.get("score"))
        synthetic_band = str(metadata.get("band") or "").lower()
        synthetic_scan_status = str(metadata.get("scan_status") or "")
        if synthetic_band in {"high", "critical"} or (synthetic_score is not None and synthetic_score >= 70):
            score += 40
            reasons.append("high-band synthetic-media screening hit")
        elif synthetic_band in {"medium", "elevated", "moderate"} or (
            synthetic_score is not None and synthetic_score >= 35
        ):
            score += 15
            reasons.append("elevated synthetic-media screening score")
        if synthetic_scan_status == "error":
            score += 10
            reasons.append("synthetic-media scan error requires examiner follow-up")
        reasons.append("synthetic-media score orders review only; it is not an authenticity verdict")
    if any(token in title_preview for token in ("password", "credential", "token", "secret", "powershell", "rundll32", "wmic", "bitlocker")):
        score += 15
        reasons.append("high-value keyword context")
    if metadata.get("ai_service") or metadata.get("ai_conversation_candidate_count"):
        score += 12
        reasons.append("AI-service activity context")
    if metadata.get("source_hashes") or metadata.get("record_hashes"):
        reasons.append("hash-backed source reference")
    if metadata.get("parser_confidence") not in (None, ""):
        reasons.append("parser confidence available")

    score = max(0, min(100, score))
    if score >= 70:
        level = "high"
        recommended_action = "verify source, preserve hash context, and consider report inclusion"
    elif score >= 35:
        level = "medium"
        recommended_action = "review source preview and classify relevance"
    else:
        level = "low"
        recommended_action = "triage when higher-priority hits are cleared"
    return {
        "score": score,
        "level": level,
        "reasons": reasons[:6],
        "recommended_action": recommended_action,
    }
