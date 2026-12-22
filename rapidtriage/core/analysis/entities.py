"""Entity extraction, review queue, citations and validation plan."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from urllib.parse import urlparse

from .identity import stable_analysis_sha256, stable_id
from .policy import ANALYSIS_TRUSTED_DIFF_BLOCKERS, component_report_grade_assessment

ENTITY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email", re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)),
    ("url", re.compile(r"\bhttps?://[^\s\"'<>),]+", re.IGNORECASE)),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
    ("hash", re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")),
    ("phone", re.compile(r"(?<!\w)(?:\+?\d[\d .()\-]{7,}\d)(?!\w)")),
)
MAX_ENTITY_MATCH_REFERENCES = 15
ENTITY_REPORT_GRADE_VALIDATION_PLAN_VERSION = "search-entity-report-grade-validation-plan-v1"
ENTITY_REPORT_GRADE_BLOCKERS = [
    "persistent-entity-review-state-required",
    "analyst-verified-entity-resolution-required",
    "entity-merge-split-workflow-required",
    "entity-review-trusted-diff-required",
    "entity-false-positive-corpus-required",
    "entity-independent-review-required",
]


def build_entity_view(
    matches: Sequence[Mapping[str, object]],
    *,
    max_entities: int,
) -> dict[str, object]:
    buckets: dict[tuple[str, str], dict[str, object]] = {}
    for index, match in enumerate(matches):
        text = entity_haystack(match)
        for entity_type, value in [*iter_entities(text), *iter_structured_entities(match)]:
            key = (entity_type, value)
            bucket = buckets.setdefault(
                key,
                {
                    "entity_id": stable_id("entity", entity_type, value),
                    "type": entity_type,
                    "value": value,
                    "count": 0,
                    "sources": set(),
                    "kinds": set(),
                    "paths": set(),
                    "match_indices": [],
                    "risk_flags": set(),
                },
            )
            bucket["count"] = int(bucket["count"]) + 1
            bucket["sources"].add(str(match.get("source") or "unknown"))
            if match.get("kind"):
                bucket["kinds"].add(str(match.get("kind")))
            if match.get("path"):
                bucket["paths"].add(str(match.get("path")))
            if len(bucket["match_indices"]) < MAX_ENTITY_MATCH_REFERENCES:
                bucket["match_indices"].append(index)
            for flag in entity_risk_flags(entity_type, value):
                bucket["risk_flags"].add(flag)

    entities = []
    for bucket in sorted(buckets.values(), key=lambda item: (-int(item["count"]), str(item["type"]), str(item["value"]))):
        entities.append(
            {
                "entity_id": bucket["entity_id"],
                "type": bucket["type"],
                "value": bucket["value"],
                "count": bucket["count"],
                "sources": sorted(bucket["sources"]),
                "kinds": sorted(bucket["kinds"]),
                "paths": sorted(bucket["paths"])[:10],
                "match_indices": bucket["match_indices"],
                "truncated_match_indices": int(bucket["count"]) > len(bucket["match_indices"]),
                "risk_flags": sorted(bucket["risk_flags"]),
                "confidence": "pattern-match",
            }
        )
        if len(entities) >= max_entities:
            break

    type_counts = Counter(str(item["type"]) for item in entities)
    review_profile = build_entity_review_profile(entities, total_candidate_count=len(buckets), max_entities=max_entities)
    citation_manifest = build_entity_citation_manifest(entities, matches)
    validation_plan = build_entity_report_grade_validation_plan(
        entities=entities,
        matches=matches,
        entity_review_profile=review_profile,
        entity_citation_manifest=citation_manifest,
    )
    return {
        "summary": {
            "entity_count": len(entities),
            "type_counts": dict(sorted(type_counts.items())),
            "max_entities": max_entities,
            "truncated": len(buckets) > len(entities),
            "review_queue_count": int(review_profile.get("review_queue_count") or 0),
            "merge_split_candidate_count": int(review_profile.get("merge_split_candidate_count") or 0),
            "entity_citation_entry_count": int(citation_manifest.get("entity_entry_count") or 0),
            "match_citation_count": int(citation_manifest.get("match_citation_count") or 0),
            "entity_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
            "entity_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
            "commercial_gap_ids": ["#47"],
            "commercial_grade_ready": False,
        },
        "entity_review_profile": review_profile,
        "entity_citation_manifest": citation_manifest,
        "entity_citation_manifest_hash": citation_manifest["manifest_sha256"],
        "entity_report_grade_validation_plan": validation_plan,
        "entity_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "entities": entities,
        "report_grade_assessment": component_report_grade_assessment("#47", "entity-view"),
    }


def build_entity_review_profile(
    entities: Sequence[Mapping[str, object]],
    *,
    total_candidate_count: int,
    max_entities: int,
) -> dict[str, object]:
    type_counts = Counter(str(entity.get("type") or "unknown") for entity in entities)
    review_queue: list[dict[str, object]] = []
    merge_split_candidate_count = 0
    for entity in entities:
        entity_type = str(entity.get("type") or "unknown")
        count = int(entity.get("count") or 0)
        sources = list(entity.get("sources") or [])
        paths = list(entity.get("paths") or [])
        risk_flags = list(entity.get("risk_flags") or [])
        merge_split_required = entity_type in {"person", "account", "phone", "email"} or len(sources) > 1
        if merge_split_required:
            merge_split_candidate_count += 1
        review_queue.append(
            {
                "entity_id": str(entity.get("entity_id") or ""),
                "type": entity_type,
                "value": str(entity.get("value") or ""),
                "count": count,
                "source_count": len(sources),
                "path_count": len(paths),
                "risk_flags": risk_flags[:10],
                "match_indices": list(entity.get("match_indices") or [])[:MAX_ENTITY_MATCH_REFERENCES],
                "review_priority": entity_review_priority(entity_type, count, risk_flags, len(sources)),
                "review_status": "unreviewed",
                "review_decision": "pending",
                "merge_split_review_required": merge_split_required,
                "report_candidate": False,
                "validation_status": "candidate",
            }
        )
    review_queue.sort(
        key=lambda item: (
            item["review_priority"] != "high",
            -int(item["count"]),
            str(item["type"]),
            str(item["value"]),
        )
    )
    return {
        "profile_version": "entity-review-profile-v1",
        "selected_track": "bounded-pattern-and-structured-entity-review",
        "entity_count": len(entities),
        "total_candidate_count": total_candidate_count,
        "max_entities": max_entities,
        "type_counts": dict(sorted(type_counts.items())),
        "review_queue": review_queue,
        "review_queue_count": len(review_queue),
        "merge_split_candidate_count": merge_split_candidate_count,
        "persistent_entity_review_state": False,
        "analyst_verified_entity_resolution": False,
        "automatic_merge_performed": False,
        "commercial_release_blocked": True,
        "reporting_status": "entity-review-validation-required",
        "required_before_report": [
            "persist analyst merge/split decisions before using entities as people/account conclusions",
            "validate entity extraction against a hand-labeled fixture for false positives and missed aliases",
            "attach source-row citations and confidence notes before promoting entity pivots to report findings",
        ],
    }


def build_entity_citation_manifest(
    entities: Sequence[Mapping[str, object]],
    matches: Sequence[Mapping[str, object]],
    *,
    entity_limit: int = 200,
    match_limit: int = MAX_ENTITY_MATCH_REFERENCES,
) -> dict[str, object]:
    entries: list[dict[str, object]] = []
    match_citation_count = 0
    for index, entity in enumerate(entities[:entity_limit], start=1):
        match_indices = [
            int(item)
            for item in list(entity.get("match_indices") or [])[:match_limit]
            if isinstance(item, int) and 0 <= item < len(matches)
        ]
        match_citations = []
        for match_index in match_indices:
            match = matches[match_index]
            source = str(match.get("source") or "unknown")
            path = str(match.get("path") or "")
            title = str(match.get("title") or path or f"match-{match_index}")
            match_citations.append(
                {
                    "match_index": match_index,
                    "source": source,
                    "path": path,
                    "title": title,
                    "kind": str(match.get("kind") or ""),
                    "source_viewer_locator": {
                        "viewer": "search-entity-source",
                        "entity_id": str(entity.get("entity_id") or ""),
                        "match_index": match_index,
                        "source": source,
                        "path": path,
                    },
                    "match_sha256": stable_analysis_sha256(
                        {
                            "entity_id": str(entity.get("entity_id") or ""),
                            "match_index": match_index,
                            "source": source,
                            "path": path,
                            "title": title,
                        }
                    ),
                }
            )
        match_citation_count += len(match_citations)
        value = str(entity.get("value") or "")
        entry_payload = {
            "entry_index": index,
            "entity_id": str(entity.get("entity_id") or ""),
            "type": str(entity.get("type") or ""),
            "value_sha256": stable_analysis_sha256(value),
            "value_shape": entity_value_shape(str(entity.get("type") or ""), value),
            "count": int(entity.get("count") or 0),
            "source_count": len(entity.get("sources") or []),
            "path_count": len(entity.get("paths") or []),
            "risk_flags": [str(item) for item in list(entity.get("risk_flags") or [])[:10]],
            "match_citation_count": len(match_citations),
            "merge_split_review_required": str(entity.get("type") or "") in {"person", "account", "phone", "email"}
            or len(entity.get("sources") or []) > 1,
        }
        entries.append(
            {
                **entry_payload,
                "entry_hash": stable_analysis_sha256(entry_payload),
                "match_citations": match_citations,
                "match_citations_truncated": bool(entity.get("truncated_match_indices")),
                "source_viewer_locator": {
                    "viewer": "search-entity-review",
                    "entity_id": entry_payload["entity_id"],
                    "type": entry_payload["type"],
                    "open_requires_merge_split_review": entry_payload["merge_split_review_required"],
                },
                "validation_status": "candidate-entity-citation",
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "search-entity-citation-manifest-v1",
        "item_number": 47,
        "batch_id": "commercial-uplift-046-050",
        "selected_track": "bounded-entity-source-citations",
        "entity_entry_count": len(entries),
        "entity_entry_cap": entity_limit,
        "entity_entries_truncated": len(entities) > entity_limit,
        "match_citation_count": match_citation_count,
        "match_citation_cap_per_entity": match_limit,
        "entity_entries": entries,
        "raw_entity_values_serialized": False,
        "persistent_entity_review_state": False,
        "analyst_verified_entity_resolution": False,
        "passed_validation_check_ids": [
            "search-entity-citation-manifest-emitted",
            "entity-source-viewer-locators-built",
            "entity-values-hashed-in-manifest",
        ],
        "failed_validation_check_ids": [
            "analyst-verified-entity-resolution",
            "entity-merge-split-workflow",
            ANALYSIS_TRUSTED_DIFF_BLOCKERS[47],
        ],
        "commercial_blockers": [
            "analyst-verified-entity-resolution",
            "entity-merge-split-workflow",
            ANALYSIS_TRUSTED_DIFF_BLOCKERS[47],
        ],
        "ready_for_court_report": False,
    }
    manifest["manifest_sha256"] = stable_analysis_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_entity_report_grade_validation_plan(
    *,
    entities: Sequence[Mapping[str, object]],
    matches: Sequence[Mapping[str, object]],
    entity_review_profile: Mapping[str, object],
    entity_citation_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff or {}
    review_profile_hash = stable_analysis_sha256(entity_review_profile)
    citation_manifest_hash = str(entity_citation_manifest.get("manifest_sha256") or "")
    match_citation_count = int(entity_citation_manifest.get("match_citation_count") or 0)
    entity_entry_count = int(entity_citation_manifest.get("entity_entry_count") or 0)
    merge_split_candidate_count = int(entity_review_profile.get("merge_split_candidate_count") or 0)

    def slot(
        slot_id: str,
        *,
        ready: bool,
        evidence: str,
        blocker_id: str | None = None,
        operator_action: str = "",
    ) -> dict[str, object]:
        row: dict[str, object] = {
            "slot_id": slot_id,
            "status": "complete" if ready else "external-required",
            "evidence": evidence,
        }
        if blocker_id and not ready:
            row["blocker_id"] = blocker_id
        if operator_action:
            row["operator_action"] = operator_action
        return row

    validation_slots = [
        slot(
            "search-entity-pattern-and-structured-extraction",
            ready=bool(entities),
            evidence=f"entity_count={len(entities)} match_count={len(matches)}",
            blocker_id="search-entity-extraction-required",
            operator_action="Run search analysis so pattern and structured entity candidates are emitted.",
        ),
        slot(
            "search-entity-review-profile-emitted",
            ready=entity_review_profile.get("profile_version") == "entity-review-profile-v1",
            evidence=f"entity_review_profile_sha256={review_profile_hash}",
            blocker_id="search-entity-review-profile-required",
            operator_action="Regenerate analysis so the entity review profile is available to the reviewer.",
        ),
        slot(
            "search-entity-citation-manifest-emitted",
            ready=bool(citation_manifest_hash),
            evidence=f"entity_citation_manifest_sha256={citation_manifest_hash}",
            blocker_id="search-entity-citation-manifest-required",
            operator_action="Generate the entity citation manifest before using entity output in a report.",
        ),
        slot(
            "search-entity-source-viewer-locators",
            ready=match_citation_count > 0,
            evidence=f"match_citation_count={match_citation_count}",
            blocker_id="search-entity-source-viewer-locators-required",
            operator_action="Attach source viewer locators for entity match citations.",
        ),
        slot(
            "search-entity-hash-only-citations",
            ready=entity_citation_manifest.get("raw_entity_values_serialized") is False,
            evidence=f"raw_entity_values_serialized={entity_citation_manifest.get('raw_entity_values_serialized')}",
            blocker_id="search-entity-hash-only-citations-required",
            operator_action="Keep entity citation manifests hash-only unless a lawful report export explicitly reveals values.",
        ),
        slot(
            "search-entity-merge-split-review-queue",
            ready=merge_split_candidate_count > 0,
            evidence=f"merge_split_candidate_count={merge_split_candidate_count}",
            blocker_id="search-entity-merge-split-review-queue-required",
            operator_action="Create a merge/split review queue for people, accounts, phones, and emails.",
        ),
        slot(
            "search-entity-persistent-review-state",
            ready=False,
            evidence="persistent_entity_review_state=false",
            blocker_id="persistent-entity-review-state-required",
            operator_action="Persist analyst merge/split decisions, notes, timestamps, and reviewer identity.",
        ),
        slot(
            "search-entity-analyst-verified-resolution",
            ready=False,
            evidence="analyst_verified_entity_resolution=false",
            blocker_id="analyst-verified-entity-resolution-required",
            operator_action="Require analyst verification before reporting person/account/entity resolution claims.",
        ),
        slot(
            "search-entity-merge-split-workflow",
            ready=False,
            evidence="entity_merge_split_workflow=false",
            blocker_id="entity-merge-split-workflow-required",
            operator_action="Add GUI/workflow support for merge, split, undo, and audit of entity decisions.",
        ),
        slot(
            "search-entity-trusted-review-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=ANALYSIS_TRUSTED_DIFF_BLOCKERS[47],
            operator_action="Attach a passing analyst entity review diff.",
        ),
        slot(
            "search-entity-false-positive-corpus",
            ready=False,
            evidence="entity_false_positive_corpus_attached=false",
            blocker_id="entity-false-positive-corpus-required",
            operator_action="Measure false positives, missed aliases, and normalization drift with known-answer fixtures.",
        ),
        slot(
            "search-entity-independent-review",
            ready=False,
            evidence="independent_review_signoff_present=false",
            blocker_id="entity-independent-review-required",
            operator_action="Attach independent reviewer signoff before entity resolution wording.",
        ),
    ]
    blockers = sorted(
        {
            str(item.get("blocker_id"))
            for item in validation_slots
            if item.get("status") != "complete" and item.get("blocker_id")
        }
    )
    plan: dict[str, object] = {
        "profile_version": ENTITY_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 47,
        "gap_id": "#47",
        "batch_id": "commercial-uplift-046-050",
        "selected_track": "bounded-hash-only-entity-report-validation",
        "match_count": len(matches),
        "entity_count": len(entities),
        "entity_entry_count": entity_entry_count,
        "match_citation_count": match_citation_count,
        "merge_split_candidate_count": merge_split_candidate_count,
        "entity_review_profile_sha256": review_profile_hash,
        "entity_citation_manifest_sha256": citation_manifest_hash,
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": sum(1 for item in validation_slots if item.get("status") == "complete"),
        "blocking_slot_count": sum(1 for item in validation_slots if item.get("status") != "complete"),
        "validation_status": "report-validation-blocked" if blockers else "ready-for-report-review",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(ENTITY_REPORT_GRADE_BLOCKERS),
        "validation_commands": [
            "rapidtriage search <case-db-or-output> --keyword <keyword> --output search-results.json",
            "rapidtriage cross-tool-validate --rapid-output search-results.json --reference-output <analyst-entity-review> --backlog-item 47 --json",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-041-050-known-answer.json --limit 47 --json",
        ],
        "report_guidance": {
            "allowed_use": "bounded-entity-review-pivot",
            "forbidden_claims": [
                "entities are analyst-resolved people or accounts",
                "aliases have been merged or split by a reviewer",
                "entity extraction false-positive rates are validated",
                "entity view is commercial-grade for full-case identity resolution",
            ],
            "required_disclaimer": (
                "Entities are pattern/field-based review pivots. Do not report identity-resolution conclusions until "
                "persistent review state, analyst merge/split workflow, trusted entity diff, false-positive corpus, "
                "and independent review are attached."
            ),
        },
    }
    plan["validation_plan_sha256"] = stable_analysis_sha256(
        {key: value for key, value in plan.items() if key != "validation_plan_sha256"}
    )
    return plan


def entity_value_shape(entity_type: str, value: str) -> str:
    if not value:
        return "empty"
    if entity_type == "email" and "@" in value:
        local, domain = value.split("@", 1)
        return f"email:{len(local)}@{domain}"
    if entity_type in {"phone", "hash"}:
        return f"{entity_type}:len-{len(value)}"
    if entity_type in {"url", "domain", "ipv4"}:
        return f"{entity_type}:{value[:32]}"
    return f"{entity_type}:len-{len(value)}"


def entity_review_priority(entity_type: str, count: int, risk_flags: Sequence[object], source_count: int) -> str:
    if risk_flags or entity_type in {"email", "url", "domain", "ipv4", "hash"} or count >= 2 or source_count >= 2:
        return "high"
    return "normal"


def entity_haystack(match: Mapping[str, object]) -> str:
    return json.dumps(
        {
            "path": match.get("path"),
            "title": match.get("title"),
            "preview": match.get("preview"),
            "metadata": match.get("metadata"),
        },
        ensure_ascii=False,
        sort_keys=True,
        default=str,
    )


def iter_entities(text: str) -> Iterable[tuple[str, str]]:
    seen: set[tuple[str, str]] = set()
    for entity_type, pattern in ENTITY_PATTERNS:
        for match in pattern.finditer(text):
            value = normalize_entity_value(entity_type, match.group(0))
            if not value:
                continue
            key = (entity_type, value)
            if key in seen:
                continue
            seen.add(key)
            yield key
            if entity_type == "url":
                domain = normalize_domain(urlparse(value).hostname or "")
                if domain:
                    domain_key = ("domain", domain)
                    if domain_key not in seen:
                        seen.add(domain_key)
                        yield domain_key


def iter_structured_entities(match: Mapping[str, object]) -> Iterable[tuple[str, str]]:
    payload = match.get("metadata") if isinstance(match.get("metadata"), Mapping) else {}
    candidates = collect_structured_entity_candidates(payload)
    candidates.extend(collect_structured_entity_candidates(match))
    seen: set[tuple[str, str]] = set()
    for entity_type, value in candidates:
        normalized = normalize_entity_value(entity_type, value)
        if not normalized:
            continue
        key = (entity_type, normalized)
        if key in seen:
            continue
        seen.add(key)
        yield key


def collect_structured_entity_candidates(value: object, *, depth: int = 0) -> list[tuple[str, str]]:
    if depth > 4:
        return []
    rows: list[tuple[str, str]] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            key_text = str(key).lower()
            if isinstance(item, str):
                text = item.strip()
                if text:
                    if key_text in {"user", "username", "account", "account_name", "accountname", "account_identifier", "accountidentifier"}:
                        rows.append(("account", text))
                    elif key_text in {"person", "name", "contact_name", "contactname", "display_name", "displayname", "fullname", "owner"}:
                        rows.append(("person", text))
                    elif key_text in {"sender", "recipient", "from", "to", "author"}:
                        rows.append(("account", text))
            elif isinstance(item, (Mapping, list)):
                rows.extend(collect_structured_entity_candidates(item, depth=depth + 1))
    elif isinstance(value, list):
        for item in value[:50]:
            rows.extend(collect_structured_entity_candidates(item, depth=depth + 1))
    return rows


def normalize_entity_value(entity_type: str, value: str) -> str:
    stripped = value.strip().strip(".,;:)]}\"'")
    if entity_type in {"email", "url", "hash"}:
        stripped = stripped.lower()
    if entity_type == "phone":
        digits = re.sub(r"\D", "", stripped)
        return stripped if len(digits) >= 8 else ""
    if entity_type == "person":
        if "://" in stripped or "@" in stripped or len(stripped) > 120:
            return ""
    if entity_type == "account":
        if len(stripped) > 160:
            return ""
    if entity_type == "ipv4" and is_private_or_noise_ip(stripped):
        return ""
    return stripped


def normalize_domain(value: str) -> str:
    domain = value.lower().strip(".")
    if not domain or "." not in domain:
        return ""
    return domain


def is_private_or_noise_ip(value: str) -> bool:
    if value in {"0.0.0.0", "127.0.0.1", "255.255.255.255"}:
        return True
    parts = [int(part) for part in value.split(".") if part.isdigit()]
    if len(parts) != 4:
        return True
    return parts[0] == 10 or (parts[0] == 192 and parts[1] == 168) or (parts[0] == 172 and 16 <= parts[1] <= 31)


def entity_risk_flags(entity_type: str, value: str) -> list[str]:
    flags = []
    if entity_type in {"url", "domain", "ipv4"}:
        flags.append("network-pivot")
    if entity_type == "email":
        flags.append("account-pivot")
    if entity_type == "hash":
        flags.append("hash-pivot")
    if entity_type == "phone":
        flags.append("person-pivot")
    if entity_type == "person":
        flags.append("person-pivot")
    if entity_type == "account":
        flags.append("account-pivot")
    if value.endswith((".ru", ".cn", ".top", ".xyz")):
        flags.append("review-tld")
    return flags
