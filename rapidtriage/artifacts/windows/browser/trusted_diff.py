"""Browser comparison against trusted tool rows."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from .ai_transcript import build_ai_transcript_summary
from .constants import (
    AI_TRANSCRIPT_TRUSTED_TOOLS,
    BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
    BROWSER_SECRET_TRUSTED_TOOLS,
    BROWSER_TRUSTED_TOOLS,
)
from .values import normalize_key


def build_browser_secret_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_browser_diff_payload(
        index_browser_secret_rows(rapid_rows),
        index_browser_secret_rows(trusted_rows),
        trusted_tool=trusted_tool,
        mode="browser-secret-trusted-diff-v1",
        blocker=BROWSER_SECRET_TRUSTED_DIFF_BLOCKER,
        key_label="secret_key",
        trusted_tools=BROWSER_SECRET_TRUSTED_TOOLS,
        fail_decision="do-not-use-browser-secret-output-as-final",
    )


def build_browser_storage_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_browser_diff_payload(
        index_browser_storage_rows(rapid_rows),
        index_browser_storage_rows(trusted_rows),
        trusted_tool=trusted_tool,
        mode="browser-storage-trusted-diff-v1",
        blocker="browser-storage-trusted-diff-required",
        key_label="storage_key",
    )


def build_browser_timeline_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    rapid_index, trusted_index = pair_browser_timeline_rows(
        group_browser_timeline_rows(rapid_rows), group_browser_timeline_rows(trusted_rows)
    )
    acquisition_identity = reconcile_browser_acquisition_identity(rapid_index, trusted_index)
    payload = build_browser_diff_payload(
        rapid_index,
        trusted_index,
        trusted_tool=trusted_tool,
        mode="browser-timeline-trusted-diff-v1",
        blocker="browser-timeline-trusted-diff-required",
        key_label="timeline_key",
    )
    payload["acquisition_identity"] = acquisition_identity
    if acquisition_identity["unresolved_count"]:
        # Equal content from an acquisition nobody can name is not a verified
        # comparison of *this* evidence: the result stays undetermined.
        if payload["status"] == "pass":
            payload["status"] = "acquisition-identity-unresolved"
        payload["commercial_grade_evidence"] = False
        blockers = list(payload["reportability_decision"]["blockers"])
        payload["reportability_decision"] = {
            "decision": "do-not-use-browser-output-as-final",
            "blockers": [*blockers, "browser-acquisition-identity-unresolved"],
        }
    return payload


def build_ai_transcript_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    return build_browser_diff_payload(
        index_ai_transcript_rows(rapid_rows),
        index_ai_transcript_rows(trusted_rows),
        trusted_tool=trusted_tool,
        mode="ai-transcript-trusted-diff-v1",
        blocker="ai-transcript-trusted-export-diff-required",
        key_label="conversation_key",
        trusted_tools=AI_TRANSCRIPT_TRUSTED_TOOLS,
        fail_decision="do-not-use-ai-transcript-output-as-final",
    )


def index_browser_storage_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        for payload in browser_storage_diff_payloads(row):
            browser = normalized_diff_value(first_alias(payload, "browser"))
            profile = normalized_diff_value(first_alias(payload, "profile"))
            storage_type = normalized_diff_value(first_alias(payload, "storage_type", "type", "store_type"))
            storage_name = normalized_diff_value(
                first_alias(payload, "storage_name", "name", "store_name", "path", "relative_path")
            )
            key = "|".join(item for item in (browser, profile, storage_type, storage_name) if item)
            if not key:
                continue
            indexed[key] = {
                "browser": browser,
                "profile": profile,
                "storage_type": storage_type,
                "storage_name": storage_name,
                "relative_path": normalized_diff_value(first_alias(payload, "relative_path", "path", "source_path")),
                "artifact_hint": normalized_diff_value(first_alias(payload, "artifact_hint", "hint", "artifact")),
                "file_count": normalized_browser_int_text(first_alias(payload, "file_count", "files", "count")),
                "total_bytes": normalized_browser_int_text(first_alias(payload, "total_bytes", "size", "bytes")),
                "is_file": normalized_browser_bool_text(first_alias(payload, "is_file", "file")),
                "sensitive": normalized_browser_bool_text(
                    first_alias(payload, "sensitive", "contains_secrets", "scope_sensitive")
                ),
                "sample_hashes": normalized_browser_list(first_alias(payload, "sample_hashes", "sample_files", "hashes")),
                "inventory_truncated": normalized_browser_bool_text(
                    first_alias(payload, "inventory_truncated", "truncated")
                ),
            }
    return indexed


def browser_storage_diff_payloads(row: Mapping[str, object]) -> list[Mapping[str, object]]:
    payload = browser_diff_row_payload(row)
    nested = payload.get("storage_inventory")
    if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes, bytearray)):
        expanded: list[Mapping[str, object]] = []
        for item in nested:
            if not isinstance(item, Mapping):
                continue
            child = dict(item)
            child.setdefault("browser", payload.get("browser", ""))
            child.setdefault("profile", payload.get("profile", ""))
            expanded.append(child)
        if expanded:
            return expanded
    return [payload]


def browser_diff_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    details = row.get("details")
    if not isinstance(details, Mapping):
        return row
    payload = dict(details)
    for key, value in row.items():
        if key == "details":
            continue
        payload.setdefault(key, value)
    return payload


def normalized_browser_int_text(value: object) -> str:
    if value in (None, ""):
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return normalized_diff_value(text)


def normalized_browser_bool_text(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = normalized_diff_value(value)
    if text in {"1", "yes", "y", "true", "enabled"}:
        return "true"
    if text in {"0", "no", "n", "false", "disabled"}:
        return "false"
    return text


def normalized_browser_list(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in re.split(r"[\r\n,;|]", value) if part.strip()]
    elif isinstance(value, Mapping):
        parts = [normalize_browser_list_item(value)]
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        parts = [normalize_browser_list_item(item) for item in value]
    else:
        parts = [str(value).strip()]
    return "|".join(sorted({normalized_diff_value(part) for part in parts if part}))


def normalize_browser_list_item(value: object) -> str:
    if isinstance(value, Mapping):
        hashes = value.get("hashes")
        if isinstance(hashes, Mapping):
            digest = first_alias(hashes, "sha256", "sha1", "md5")
            if digest:
                return str(digest)
        return str(first_alias(value, "sha256", "sha1", "md5", "relative_path", "path", "name", "value"))
    return str(value)


def index_browser_secret_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        for payload in browser_secret_diff_payloads(row):
            browser = normalized_diff_value(first_alias(payload, "browser"))
            profile = normalized_diff_value(first_alias(payload, "profile"))
            storage_type = normalized_diff_value(first_alias(payload, "storage_type", "type"))
            storage_name = normalized_diff_value(first_alias(payload, "storage_name", "name", "path"))
            legal_authority_id = normalized_diff_value(first_alias(payload, "legal_authority_id", "authority_record_id"))
            audit_event_id = normalized_diff_value(first_alias(payload, "audit_event_id", "audit_id"))
            key = "|".join(item for item in (browser, profile, storage_type, storage_name, legal_authority_id) if item)
            if not key:
                continue
            indexed[key] = {
                "browser": browser,
                "profile": profile,
                "storage_type": storage_type,
                "storage_name": storage_name,
                "raw_secret_values_extracted": normalized_diff_value(
                    first_alias(payload, "raw_secret_values_extracted", "secrets_extracted")
                ),
                "legal_authority_id": legal_authority_id,
                "audit_event_id": audit_event_id,
            }
    return indexed


def browser_secret_diff_payloads(row: Mapping[str, object]) -> list[Mapping[str, object]]:
    payload = browser_diff_row_payload(row)
    nested = payload.get("storage_inventory")
    if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes, bytearray)):
        expanded: list[Mapping[str, object]] = []
        for item in nested:
            if not isinstance(item, Mapping):
                continue
            if item.get("sensitive") is False:
                continue
            child = dict(item)
            child.setdefault("browser", payload.get("browser", ""))
            child.setdefault("profile", payload.get("profile", ""))
            child.setdefault("raw_secret_values_extracted", payload.get("raw_secret_values_extracted", False))
            child.setdefault("legal_authority_id", payload.get("legal_authority_id", ""))
            child.setdefault("audit_event_id", payload.get("audit_event_id", ""))
            expanded.append(child)
        if expanded:
            return expanded
    return [payload]


def index_ai_transcript_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        for payload in ai_transcript_diff_payloads(row):
            service = normalized_diff_value(first_alias(payload, "ai_service", "service", "provider"))
            question = normalized_diff_value(first_alias(payload, "question", "prompt", "user_text", "user_message"))
            answer = normalized_diff_value(first_alias(payload, "answer", "response", "assistant_text", "assistant_message"))
            timestamp = normalized_diff_value(first_alias(payload, "timestamp", "created_at", "message_time", "createdat"))
            source = normalized_diff_value(first_alias(payload, "source_path", "source", "export_path"))
            key = "|".join(item for item in (service, timestamp, question[:160], answer[:160]) if item)
            if not key:
                continue
            indexed[key] = {
                "ai_service": service,
                "question": question,
                "answer": answer,
                "timestamp": timestamp,
                "source_path": source,
                "source_sha256s": normalized_browser_list(
                    first_alias(payload, "source_sha256s", "source_sha256", "source_hashes", "sourcehashes")
                ),
                "question_source_path": normalized_diff_value(first_alias(payload, "question_source_path", "prompt_source_path")),
                "answer_source_path": normalized_diff_value(first_alias(payload, "answer_source_path", "response_source_path")),
                "question_source_offset": normalized_browser_int_text(
                    first_alias(payload, "question_source_offset", "prompt_offset")
                ),
                "answer_source_offset": normalized_browser_int_text(
                    first_alias(payload, "answer_source_offset", "response_offset")
                ),
                "pairing_confidence": normalized_diff_value(first_alias(payload, "pairing_confidence", "confidence_label")),
                "confidence": normalized_diff_value(first_alias(payload, "confidence", "score")),
                "storage_area": normalized_diff_value(first_alias(payload, "storage_area", "source_storage_area")),
                "pair_id": normalized_diff_value(first_alias(payload, "pair_id", "conversation_id", "id")),
            }
    return indexed


def ai_transcript_diff_payloads(row: Mapping[str, object]) -> list[Mapping[str, object]]:
    payload = browser_diff_row_payload(row)
    direct_pairs = payload.get("transcript_pairs")
    if isinstance(direct_pairs, Sequence) and not isinstance(direct_pairs, (str, bytes, bytearray)):
        expanded = expand_ai_transcript_pair_rows(payload, direct_pairs)
        if expanded:
            return expanded
    transcript = payload.get("transcript")
    if isinstance(transcript, Mapping):
        transcript_pairs = transcript.get("pairs")
        if isinstance(transcript_pairs, Sequence) and not isinstance(transcript_pairs, (str, bytes, bytearray)):
            expanded = expand_ai_transcript_pair_rows(payload, transcript_pairs)
            if expanded:
                return expanded
    conversation_rows = payload.get("conversation_rows") or payload.get("conversation_candidates")
    if isinstance(conversation_rows, Sequence) and not isinstance(conversation_rows, (str, bytes, bytearray)):
        candidate_rows = [item for item in conversation_rows if isinstance(item, Mapping)]
        if candidate_rows:
            summary = build_ai_transcript_summary(candidate_rows)
            expanded = expand_ai_transcript_pair_rows(payload, summary.get("pairs") or [])
            if expanded:
                return expanded
    return [payload]


def expand_ai_transcript_pair_rows(
    parent: Mapping[str, object],
    pairs: Sequence[object],
) -> list[Mapping[str, object]]:
    expanded: list[Mapping[str, object]] = []
    for pair in pairs:
        if not isinstance(pair, Mapping):
            continue
        child = dict(pair)
        child.setdefault("ai_service", parent.get("ai_service") or parent.get("service") or parent.get("provider") or "")
        child.setdefault("timestamp", parent.get("timestamp") or parent.get("created_at") or "")
        child.setdefault("source_path", parent.get("source_path") or "")
        evidence = child.get("pairing_evidence")
        if isinstance(evidence, Mapping):
            child.setdefault("question_source_offset", evidence.get("question_source_offset"))
            child.setdefault("answer_source_offset", evidence.get("answer_source_offset"))
            child.setdefault("storage_area", evidence.get("storage_area"))
        expanded.append(child)
    return expanded


def group_browser_timeline_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, list[dict[str, str]]]:
    """Group timeline rows by user, browser, profile, type, time and URL.

    The user is part of the key so one user's rows cannot stand in for another
    user's identical URL/time; rows sharing a key stay separate entries so the
    comparison counts multiplicity instead of collapsing duplicates. Each entry
    also carries its acquisition identity -- the source database SHA-256 and
    path and the SQLite row id.
    """
    grouped: dict[str, list[dict[str, str]]] = {}
    for row in rows:
        for payload in browser_timeline_diff_payloads(row):
            user = normalized_diff_value(first_alias(payload, "user", "user_name", "username", "profile_user"))
            browser = normalized_diff_value(first_alias(payload, "browser"))
            profile = normalized_diff_value(first_alias(payload, "profile"))
            url = normalized_diff_value(first_alias(payload, "url", "source_url", "target_url"))
            timestamp = normalized_diff_value(first_alias(payload, "timestamp", "visit_time", "start_time", "started_at"))
            timeline_type = normalized_diff_value(first_alias(payload, "timeline_type", "type", "row_type"))
            base_key = "|".join(item for item in (user, browser, profile, timeline_type, timestamp, url) if item)
            if not base_key:
                continue
            grouped.setdefault(base_key, []).append(
                {
                    "user": user,
                    "browser": browser,
                    "profile": profile,
                    "timeline_type": timeline_type,
                    "url": url,
                    "timestamp": timestamp,
                    "title": normalized_diff_value(first_alias(payload, "title", "page_title")),
                    "domain": normalized_diff_value(first_alias(payload, "domain", "host", "hostname")),
                    "transition": normalized_diff_value(first_alias(payload, "transition", "transition_type")),
                    "visit_count": normalized_browser_int_text(first_alias(payload, "visit_count", "visitcount")),
                    "typed_count": normalized_browser_int_text(first_alias(payload, "typed_count", "typedcount")),
                    "target_path": normalized_diff_value(first_alias(payload, "target_path", "download_path", "filename")),
                    "total_bytes": normalized_browser_int_text(first_alias(payload, "total_bytes", "bytes", "size")),
                    "state": normalized_browser_int_text(first_alias(payload, "state", "download_state")),
                    "ended_at": normalized_diff_value(first_alias(payload, "ended_at", "end_time", "completed_at")),
                    "ai_service": normalized_diff_value(first_alias(payload, "ai_service", "service")),
                    "source_table": normalized_diff_value(first_alias(payload, "source_table", "table")),
                    "source_index": normalized_browser_int_text(first_alias(payload, "source_index", "row_index", "index")),
                    "source_row_id": normalized_browser_int_text(first_alias(payload, "source_row_id", "row_id", "rowid")),
                    "source_sha256": normalized_diff_value(first_alias(payload, "source_sha256", "sha256")),
                    "source_path": normalized_diff_value(first_alias(payload, "source_path", "source_file")),
                }
            )
    for entries in grouped.values():
        entries.sort(key=lambda item: (len(item["source_row_id"]), item["source_row_id"], item["source_sha256"], item["source_path"]))
    return grouped


def pair_browser_timeline_rows(
    rapid_groups: Mapping[str, list[dict[str, str]]],
    trusted_groups: Mapping[str, list[dict[str, str]]],
) -> tuple[dict[str, dict[str, str]], dict[str, dict[str, str]]]:
    """Key both sides so repeated rows of one key pair by acquisition.

    Within a key, a rapid row pairs first with the trusted row of the same
    source SHA-256, then of the same source path -- an identifier both sides
    carry -- and only the rest pair in sorted order. Paired rows get the same
    key (``key``, ``key#2`` ...); a side's surplus rows get keys the other side
    lacks. Sorting each side on its own would cross two correct acquisitions
    when one side names them by hash and the other by path.
    """
    rapid_index: dict[str, dict[str, str]] = {}
    trusted_index: dict[str, dict[str, str]] = {}
    for base_key in sorted(set(rapid_groups) | set(trusted_groups)):
        rapid = list(rapid_groups.get(base_key, []))
        trusted = list(trusted_groups.get(base_key, []))
        pairs: list[tuple[dict[str, str], dict[str, str]]] = []
        for field in ("source_sha256", "source_path"):
            for rapid_entry in list(rapid):
                if not rapid_entry[field]:
                    continue
                position = next(
                    (index for index, entry in enumerate(trusted) if entry[field] == rapid_entry[field]),
                    None,
                )
                if position is None:
                    continue
                pairs.append((rapid_entry, trusted.pop(position)))
                rapid.remove(rapid_entry)
        pairs.extend(zip(rapid, trusted))
        surplus_rapid, surplus_trusted = rapid[len(trusted) :], trusted[len(rapid) :]
        count = 0
        for rapid_entry, trusted_entry in pairs:
            count += 1
            key = base_key if count == 1 else f"{base_key}#{count}"
            rapid_index[key], trusted_index[key] = rapid_entry, trusted_entry
        for side, surplus in ((rapid_index, surplus_rapid), (trusted_index, surplus_trusted)):
            for offset, entry in enumerate(surplus, start=count + 1):
                side[base_key if offset == 1 else f"{base_key}#{offset}"] = entry
    return rapid_index, trusted_index


def reconcile_browser_acquisition_identity(
    rapid_index: Mapping[str, dict[str, str]],
    trusted_index: Mapping[str, dict[str, str]],
) -> dict[str, object]:
    """Compare each matched row's acquisition by SHA-256 when both sides name
    one (a relocated copy of the same bytes still matches), else by source path.
    Rows where either side names neither are counted as identity-unresolved."""
    by_sha256 = by_path = unresolved = 0
    for key in set(rapid_index) & set(trusted_index):
        rapid, trusted = rapid_index[key], trusted_index[key]
        if rapid["source_sha256"] and trusted["source_sha256"]:
            rapid["source_path"] = trusted["source_path"] = ""
            by_sha256 += 1
            continue
        rapid["source_sha256"] = trusted["source_sha256"] = ""
        if rapid["source_path"] and trusted["source_path"]:
            by_path += 1
        else:
            unresolved += 1
    return {
        "compared_by_sha256": by_sha256,
        "compared_by_source_path": by_path,
        "unresolved_count": unresolved,
        "status": "acquisition-identity-unresolved" if unresolved else "acquisition-identity-compared",
    }


def browser_timeline_diff_payloads(row: Mapping[str, object]) -> list[Mapping[str, object]]:
    payload = browser_diff_row_payload(row)
    nested = payload.get("unified_timeline")
    if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes, bytearray)):
        expanded: list[Mapping[str, object]] = []
        for item in nested:
            if not isinstance(item, Mapping):
                continue
            child = dict(item)
            child.setdefault("browser", payload.get("browser", ""))
            child.setdefault("profile", payload.get("profile", ""))
            child.setdefault("user", payload.get("user", ""))
            expanded.append(child)
        if expanded:
            return expanded
    return [payload]


def build_browser_diff_payload(
    rapid_index: Mapping[str, Mapping[str, str]],
    trusted_index: Mapping[str, Mapping[str, str]],
    *,
    trusted_tool: str,
    mode: str,
    blocker: str,
    key_label: str,
    trusted_tools: set[str] | None = None,
    fail_decision: str = "do-not-use-browser-output-as-final",
) -> dict[str, object]:
    trusted_tool_set = trusted_tools or BROWSER_TRUSTED_TOOLS
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in trusted_tool_set
    }
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append({key_label: key, "field": field, "rapid_value": rapid_value, "trusted_value": trusted_value})
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": mode,
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else fail_decision,
            "blockers": [] if status == "pass" else [blocker],
        },
    }


def first_alias(row: Mapping[str, object], *aliases: str) -> object:
    normalized = {normalize_key(key): value for key, value in row.items()}
    for alias in aliases:
        value = normalized.get(normalize_key(alias))
        if value not in (None, ""):
            return value
    return ""


def normalized_diff_value(value: object) -> str:
    return " ".join(str(value or "").strip().lower().replace("\\", "/").split())
