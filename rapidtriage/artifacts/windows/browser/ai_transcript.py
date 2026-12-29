"""AI transcript pairing, citations and manifests."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..._shared import mapping_field, stable_json_sha256
from .constants import (
    AI_SERVICE_DOMAINS,
    AI_TRANSCRIPT_BLOCKERS,
    FUNCTIONAL_SOURCE_BATCH_ID,
    MAX_AI_CONVERSATION_ROWS,
    MAX_AI_STORAGE_FILE_BYTES,
    MAX_AI_STORAGE_FILES,
    PARSER_VERSION,
    QC_PREP_AI_TRANSCRIPT_CONTRACT,
    QC_PREP_AI_TRANSCRIPT_GOAL,
    QC_PREP_AI_TRANSCRIPT_ITEM,
)
from .values import count_field


def count_direction(conversation_rows: Sequence[Mapping[str, object]], direction: str) -> int:
    return sum(1 for row in conversation_rows if row.get("direction") == direction)


def ai_transcript_evidence(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    conversation_rows: Sequence[Mapping[str, object]],
) -> dict[str, dict[str, object]]:
    """Paired transcript, source summary and candidate manifest of the recovered rows."""
    transcript = build_ai_transcript_summary(conversation_rows)
    source_summary = summarize_ai_conversation_sources(conversation_rows)
    return {
        "transcript": transcript,
        "source_summary": source_summary,
        "candidate_manifest": build_ai_transcript_candidate_manifest(
            browser=browser,
            profile=profile,
            user=user,
            profile_dir=profile_dir,
            conversation_rows=conversation_rows,
            transcript=transcript,
            source_summary=source_summary,
        ),
    }


def _thread(row: Mapping[str, object]) -> tuple[object, ...]:
    if row.get("conversation_id"):
        return ("id", row["conversation_id"])
    if row.get("container_pointer") is not None:
        return ("container", row.get("source_path"), row.get("document_index"), row["container_pointer"])
    # WHY: browser evidence can hold a question and its answer in different files; such a pair is rated lower, not dropped.
    return ("storage",)


def build_ai_transcript_summary(conversation_rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    pairs: list[dict[str, object]] = []
    pending: dict[tuple[object, ...], Mapping[str, object]] = {}
    nodes: dict[tuple[tuple[object, ...], object], Mapping[str, object] | None] = {}
    for row in conversation_rows:
        if row.get("node_id"):
            key = (_thread(row), row["node_id"])
            nodes[key] = None if key in nodes else row
    linked = {(_thread(r), r["parent_id"]) for r in conversation_rows if r.get("direction") == "answer" and r.get("parent_id")}
    used: set[int] = set()
    for row in conversation_rows:
        direction = row.get("direction")
        thread = _thread(row)
        if direction == "question":
            pending.pop(thread, None)
            if not row.get("gap_after") and (thread, row.get("node_id")) not in linked:
                pending[thread] = row
        elif direction == "answer":
            question = nodes.get((thread, row["parent_id"])) if row.get("parent_id") else pending.pop(thread, None)
            if question is not None and question.get("direction") == "question":
                used.add(id(question))
                pairs.append(build_ai_transcript_pair(question, row, len(pairs)))
    question_count = count_direction(conversation_rows, "question")
    answer_count = count_direction(conversation_rows, "answer")
    orphan_questions = question_count - len(used)
    orphan_answers = answer_count - len(pairs)
    complete_pair_count = len(pairs)
    denominator = max(question_count, answer_count, 1)
    completeness_score = round(min(1.0, complete_pair_count / denominator), 3)
    if complete_pair_count and orphan_questions == 0 and orphan_answers == 0:
        validation_status = "paired-candidate"
    elif complete_pair_count:
        validation_status = "partial-paired-candidate"
    elif conversation_rows:
        validation_status = "unpaired-candidate"
    else:
        validation_status = "none"
    return {
        "question_count": question_count,
        "answer_count": answer_count,
        "pair_count": len(pairs),
        "complete_pair_count": complete_pair_count,
        "orphan_question_count": orphan_questions,
        "orphan_answer_count": orphan_answers,
        "completeness_score": completeness_score,
        "validation_status": validation_status,
        "pairing_confidence_summary": summarize_pairing_confidence(pairs),
        "pairs": pairs,
    }


def build_ai_transcript_pair(question: Mapping[str, object], answer: Mapping[str, object], index: int) -> dict[str, object]:
    service = str(question.get("ai_service") or answer.get("ai_service") or "AI service")
    question_text = str(question.get("text") or "")
    answer_text = str(answer.get("text") or "")
    source_hashes = sorted(
        {
            str(value)
            for value in (question.get("source_sha256"), answer.get("source_sha256"))
            if value
        }
    )
    source_paths = sorted(
        {
            str(value)
            for value in (question.get("source_path"), answer.get("source_path"))
            if value
        }
    )
    confidence = min(float(question.get("confidence") or 0), float(answer.get("confidence") or 0))
    pair_material = f"{service}\n{question_text}\n{answer_text}\n{','.join(source_hashes)}"
    conversation_id = str(question.get("conversation_id") or "")
    if conversation_id:
        # WHY: identical exchanges in separate threads of one export need distinct evidence citations.
        pair_material += f"\n{conversation_id}"
    same_source = bool(source_hashes) and len(source_hashes) == 1
    return {
        "pair_id": hashlib.sha256(pair_material.encode("utf-8", "surrogatepass")).hexdigest()[:24],
        "pair_index": index,
        "ai_service": service,
        **({"conversation_id": conversation_id} if conversation_id else {}),
        "question": question_text,
        "answer": answer_text,
        "question_source_path": str(question.get("source_path") or ""),
        "answer_source_path": str(answer.get("source_path") or ""),
        "source_paths": source_paths,
        "source_sha256s": source_hashes,
        "same_source": same_source,
        "pairing_evidence": {
            "question_source_path": str(question.get("source_path") or ""),
            "answer_source_path": str(answer.get("source_path") or ""),
            "question_source_offset": question.get("source_offset"),
            "answer_source_offset": answer.get("source_offset"),
            "question_source_json_pointer": str(question.get("source_json_pointer") or ""),
            "answer_source_json_pointer": str(answer.get("source_json_pointer") or ""),
            "same_source_hash": same_source,
            "source_ordering": "explicit-parent" if answer.get("parent_id") else "question-before-answer",
            "storage_area": str(question.get("storage_area") or answer.get("storage_area") or ""),
            "validation_required": True,
        },
        "confidence": round(confidence, 3),
        "pairing_confidence": classify_pairing_confidence(confidence, same_source),
        "validation_status": "paired-candidate",
        "evidence_note": "Verify the reply parent or sequence against the original source before reporting.",
    }


def build_ai_transcript_candidate_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    conversation_rows: Sequence[Mapping[str, object]],
    transcript: Mapping[str, object],
    source_summary: Mapping[str, object],
) -> dict[str, object]:
    candidate_citations = [
        ai_conversation_candidate_citation(
            browser=browser,
            profile=profile,
            user=user,
            profile_dir=profile_dir,
            row=row,
            source_index=index,
        )
        for index, row in enumerate(conversation_rows[:MAX_AI_CONVERSATION_ROWS])
    ]
    pair_citations = [
        ai_transcript_pair_citation(pair, source_index=index)
        for index, pair in enumerate(transcript.get("pairs") or [])
        if isinstance(pair, Mapping)
    ]
    manifest: dict[str, object] = {
        "manifest_version": "ai-transcript-candidate-manifest-v1",
        "item_number": 48,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "gap_id": "#48",
        "commercial_gap_ids": ["#21", "#48"],
        "qc_prep_item_number": QC_PREP_AI_TRANSCRIPT_ITEM,
        "qc_prep_item_goal": QC_PREP_AI_TRANSCRIPT_GOAL,
        "qc_prep_contract": dict(QC_PREP_AI_TRANSCRIPT_CONTRACT),
        "browser": browser,
        "profile": profile,
        "user": user,
        "profile_dir": str(profile_dir.resolve()),
        "supported_ai_services": sorted({label for _domain, label in AI_SERVICE_DOMAINS}),
        "detected_service_counts": source_summary.get("service_counts") or [],
        "source_file_count": int(source_summary.get("source_file_count") or 0),
        "source_sha256s": list(source_summary.get("source_sha256s") or [])[:25],
        "storage_area_counts": source_summary.get("storage_area_counts") or [],
        "candidate_row_count": len(conversation_rows),
        "candidate_citation_count": len(candidate_citations),
        "pair_count": int(transcript.get("pair_count") or 0),
        "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
        "orphan_question_count": int(transcript.get("orphan_question_count") or 0),
        "orphan_answer_count": int(transcript.get("orphan_answer_count") or 0),
        "completeness_score": transcript.get("completeness_score"),
        "pairing_confidence_summary": transcript.get("pairing_confidence_summary") or {},
        "json_pointer_locator_count": int(source_summary.get("json_pointer_count") or 0),
        "export_schema_id_counts": source_summary.get("export_schema_id_counts") or [],
        "candidate_citations": candidate_citations,
        "pair_citations": pair_citations,
        "large_data_controls": {
            "max_ai_storage_files": MAX_AI_STORAGE_FILES,
            "max_ai_storage_file_bytes": MAX_AI_STORAGE_FILE_BYTES,
            "max_ai_conversation_rows": MAX_AI_CONVERSATION_ROWS,
            "candidate_rows_bounded": len(conversation_rows) > len(candidate_citations),
            "text_hashes_preserved": True,
            "raw_storage_open_requires_source_review": True,
        },
        "review_workflow": {
            "default_view": "chat-like-pair-review",
            "metadata_collapsed_by_default": True,
            "source_viewer": "raw-storage-file-offset",
            "recommended_grouping": ["ai_service", "source_storage_kind", "pairing_confidence"],
            "required_before_report": [
                "verify each prompt/answer against the cited raw storage file and offset",
                "attach service-side export or trusted browser fixture diff before claiming completeness",
                "record service/schema version for the detected AI provider",
                "document orphan prompt/answer and deleted-fragment limitations",
            ],
        },
        "validation_status": "candidate-paired-validation-required",
    }
    manifest["manifest_sha256"] = stable_json_sha256(manifest)
    return manifest


def build_ai_transcript_schema_validation_manifest(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    conversation_rows: Sequence[Mapping[str, object]],
    transcript: Mapping[str, object],
    source_summary: Mapping[str, object],
    candidate_manifest: Mapping[str, object],
) -> dict[str, object]:
    service_counts = count_field(conversation_rows, "ai_service")
    service_matrix = [
        {
            "ai_service": str(row.get("value") or ""),
            "candidate_count": int(row.get("count") or 0),
            "service_side_export_validated": False,
            "schema_version_known": False,
            "deleted_fragment_recovery_validated": False,
            "trusted_export_diff_status": "not-attached",
            "reportability": "candidate-review-only",
        }
        for row in service_counts
    ]
    manifest: dict[str, object] = {
        "manifest_version": "ai-transcript-schema-validation-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-021-025",
        "item_number": 21,
        "gap_id": "#21",
        "qc_prep_item_number": QC_PREP_AI_TRANSCRIPT_ITEM,
        "qc_prep_item_goal": QC_PREP_AI_TRANSCRIPT_GOAL,
        "qc_prep_contract": dict(QC_PREP_AI_TRANSCRIPT_CONTRACT),
        "browser": browser,
        "profile": profile,
        "user": user,
        "profile_dir": str(profile_dir.resolve()),
        "supported_ai_services": sorted({label for _domain, label in AI_SERVICE_DOMAINS}),
        "detected_service_counts": service_counts,
        "service_schema_matrix": service_matrix,
        "source_summary": {
            "source_file_count": int(source_summary.get("source_file_count") or 0),
            "source_sha256s": list(source_summary.get("source_sha256s") or [])[:25],
            "storage_area_counts": source_summary.get("storage_area_counts") or [],
            "json_pointer_count": int(source_summary.get("json_pointer_count") or 0),
            "export_schema_id_counts": source_summary.get("export_schema_id_counts") or [],
        },
        "pairing_quality": {
            "candidate_row_count": len(conversation_rows),
            "question_count": int(transcript.get("question_count") or 0),
            "answer_count": int(transcript.get("answer_count") or 0),
            "pair_count": int(transcript.get("pair_count") or 0),
            "complete_pair_count": int(transcript.get("complete_pair_count") or 0),
            "orphan_question_count": int(transcript.get("orphan_question_count") or 0),
            "orphan_answer_count": int(transcript.get("orphan_answer_count") or 0),
            "completeness_score": transcript.get("completeness_score"),
            "pairing_confidence_summary": transcript.get("pairing_confidence_summary") or {},
        },
        "candidate_manifest_ref": {
            "manifest_sha256": str(candidate_manifest.get("manifest_sha256") or ""),
            "candidate_citation_count": int(candidate_manifest.get("candidate_citation_count") or 0),
            "pair_citation_count": len(candidate_manifest.get("pair_citations") or []),
        },
        "json_pointer_locator_status": (
            "present" if int(source_summary.get("json_pointer_count") or 0) >= len(conversation_rows) else "partial"
        ),
        "service_schema_validation_status": "service-export-and-schema-validation-required",
        "reportability": {
            "allowed_use": "ai-transcript-candidate-review-pivot",
            "decision": "do-not-report-ai-transcript-as-complete",
            "commercial_grade_ready": False,
            "blockers": list(AI_TRANSCRIPT_BLOCKERS)
            + [
                "service-side-export-not-validated",
                "service-schema-version-not-validated",
                "deleted-fragment-recovery-not-validated",
            ],
        },
        "required_before_commercial_grade": [
            "attach service-side export or trusted profile fixture for the same account/session",
            "record provider and schema version for each detected AI service",
            "diff Q/A pairs against ChatGPT/Claude/Gemini/Perplexity or detected-provider exports",
            "measure false positives and false negatives across cached, deleted, and orphan fragments",
            "cite source storage offsets and hashes for every reportable prompt/answer pair",
        ],
    }
    manifest["manifest_sha256"] = stable_json_sha256(manifest)
    return manifest


def ai_conversation_candidate_citation(
    *,
    browser: str,
    profile: str,
    user: str,
    profile_dir: Path,
    row: Mapping[str, object],
    source_index: int,
) -> dict[str, object]:
    text = str(row.get("text") or "")
    source_path = str(row.get("source_path") or "")
    source_offset = row.get("source_offset")
    citation_payload = {
        "browser": browser,
        "profile": profile,
        "user": user,
        "source_index": source_index,
        "ai_service": str(row.get("ai_service") or ""),
        "direction": str(row.get("direction") or ""),
        "role": str(row.get("role") or ""),
        "storage_area": str(row.get("storage_area") or ""),
        "source_storage_kind": str(row.get("source_storage_kind") or ""),
        "source_relative_path": str(row.get("source_relative_path") or ""),
        "source_path": source_path,
        "source_sha256": str(row.get("source_sha256") or ""),
        "source_offset": source_offset,
        "source_json_pointer": str(row.get("source_json_pointer") or ""),
        "source_locator_type": str(row.get("source_locator_type") or ""),
        "row_citation_hash": str(row.get("row_citation_hash") or ""),
        "text_sha256": hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest() if text else "",
        "text_preview": text[:160],
    }
    return {
        **citation_payload,
        "row_hash": stable_json_sha256(citation_payload),
        "source_viewer_locator": {
            "viewer": "json-pointer" if row.get("source_json_pointer") else "text-offset",
            "profile_dir": str(profile_dir.resolve()),
            "source_path": source_path,
            "source_relative_path": str(row.get("source_relative_path") or ""),
            "source_offset": source_offset,
            "source_json_pointer": str(row.get("source_json_pointer") or ""),
            "open_requires_source_validation": True,
        },
        "validation_status": "ai-candidate-source-citation",
    }


def ai_transcript_pair_citation(pair: Mapping[str, object], *, source_index: int) -> dict[str, object]:
    question = str(pair.get("question") or "")
    answer = str(pair.get("answer") or "")
    evidence = mapping_field(pair, "pairing_evidence")
    citation_payload = {
        "pair_id": str(pair.get("pair_id") or ""),
        "pair_index": int(pair.get("pair_index") or source_index),
        "ai_service": str(pair.get("ai_service") or ""),
        "pairing_confidence": str(pair.get("pairing_confidence") or ""),
        "confidence": pair.get("confidence"),
        "question_sha256": hashlib.sha256(question.encode("utf-8", "surrogatepass")).hexdigest() if question else "",
        "answer_sha256": hashlib.sha256(answer.encode("utf-8", "surrogatepass")).hexdigest() if answer else "",
        "question_preview": question[:160],
        "answer_preview": answer[:160],
        "question_source_path": str(evidence.get("question_source_path") or pair.get("question_source_path") or ""),
        "answer_source_path": str(evidence.get("answer_source_path") or pair.get("answer_source_path") or ""),
        "question_source_offset": evidence.get("question_source_offset"),
        "answer_source_offset": evidence.get("answer_source_offset"),
        "question_source_json_pointer": str(evidence.get("question_source_json_pointer") or ""),
        "answer_source_json_pointer": str(evidence.get("answer_source_json_pointer") or ""),
        "source_sha256s": list(pair.get("source_sha256s") or []),
        "same_source_hash": bool(evidence.get("same_source_hash")),
    }
    return {
        **citation_payload,
        "row_hash": stable_json_sha256(citation_payload),
        "source_viewer_locators": [
            {
                "role": "question",
                "viewer": "json-pointer" if citation_payload["question_source_json_pointer"] else "text-offset",
                "source_path": citation_payload["question_source_path"],
                "source_offset": citation_payload["question_source_offset"],
                "source_json_pointer": citation_payload["question_source_json_pointer"],
            },
            {
                "role": "answer",
                "viewer": "json-pointer" if citation_payload["answer_source_json_pointer"] else "text-offset",
                "source_path": citation_payload["answer_source_path"],
                "source_offset": citation_payload["answer_source_offset"],
                "source_json_pointer": citation_payload["answer_source_json_pointer"],
            },
        ],
        "validation_status": "paired-candidate-source-citation",
    }


def classify_pairing_confidence(confidence: float, same_source: bool) -> str:
    if same_source and confidence >= 0.8:
        return "high-candidate"
    if confidence >= 0.7:
        return "medium-candidate"
    return "low-candidate"


def summarize_pairing_confidence(pairs: Sequence[Mapping[str, object]]) -> dict[str, object]:
    counts = {"high-candidate": 0, "medium-candidate": 0, "low-candidate": 0}
    confidence_values: list[float] = []
    for pair in pairs:
        label = str(pair.get("pairing_confidence") or "low-candidate")
        counts[label] = counts.get(label, 0) + 1
        try:
            confidence_values.append(float(pair.get("confidence") or 0))
        except (TypeError, ValueError):
            continue
    average = round(sum(confidence_values) / len(confidence_values), 3) if confidence_values else 0.0
    return {
        "counts": counts,
        "average_confidence": average,
        "pairing_method": "bounded-source-order",
        "validation_required": True,
    }


def summarize_ai_conversation_sources(conversation_rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    source_paths = sorted({str(row.get("source_path") or "") for row in conversation_rows if row.get("source_path")})
    source_hashes = sorted({str(row.get("source_sha256") or "") for row in conversation_rows if row.get("source_sha256")})
    json_pointer_count = sum(1 for row in conversation_rows if row.get("source_json_pointer"))
    return {
        "source_file_count": len(source_paths),
        "source_paths": source_paths[:25],
        "source_sha256s": source_hashes[:25],
        "storage_area_counts": count_field(conversation_rows, "storage_area"),
        "service_counts": count_field(conversation_rows, "ai_service"),
        "json_pointer_count": json_pointer_count,
        "export_schema_id_counts": count_field(conversation_rows, "export_schema_id"),
    }
