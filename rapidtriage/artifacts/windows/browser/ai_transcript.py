"""Pairs of questions and answers recovered from AI service conversations."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence

from .values import count_field


def count_direction(conversation_rows: Sequence[Mapping[str, object]], direction: str) -> int:
    return sum(1 for row in conversation_rows if row.get("direction") == direction)


def build_ai_transcript_summary(conversation_rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    pairs: list[dict[str, object]] = []
    pending: dict[str, Mapping[str, object]] = {}
    orphan_questions = 0
    orphan_answers = 0
    for row in conversation_rows:
        direction = str(row.get("direction") or "")
        conversation_id = str(row.get("conversation_id") or "")
        if direction == "question":
            if conversation_id in pending:
                orphan_questions += 1
            pending[conversation_id] = row
            continue
        if direction == "answer":
            pending_question = pending.pop(conversation_id, None)
            if pending_question is None:
                orphan_answers += 1
                continue
            pairs.append(build_ai_transcript_pair(pending_question, row, len(pairs)))
    orphan_questions += len(pending)
    question_count = count_direction(conversation_rows, "question")
    answer_count = count_direction(conversation_rows, "answer")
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
            "source_ordering": "question-before-answer",
            "storage_area": str(question.get("storage_area") or answer.get("storage_area") or ""),
            "validation_required": True,
        },
        "confidence": round(confidence, 3),
        "pairing_confidence": classify_pairing_confidence(confidence, same_source),
        "validation_status": "paired-candidate",
        "evidence_note": "Question/answer pair inferred from recovered browser storage order; verify against raw source before reporting.",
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


def ai_transcript_fields(
    conversation_rows: list[dict[str, object]], transcript: Mapping[str, object], validation_checks: Mapping[str, object]
) -> dict[str, object]:
    """Counts, pairs and checks of one transcript, as the profile and the service export rows show them."""
    return {
        "ai_conversation_candidate_count": len(conversation_rows),
        "question_count": count_direction(conversation_rows, "question"),
        "answer_count": count_direction(conversation_rows, "answer"),
        "ai_service_counts": count_field(conversation_rows, "ai_service"),
        "transcript_pair_count": transcript["pair_count"],
        "complete_pair_count": transcript["complete_pair_count"],
        "orphan_question_count": transcript["orphan_question_count"],
        "orphan_answer_count": transcript["orphan_answer_count"],
        "transcript_completeness_score": transcript["completeness_score"],
        "transcript_validation_status": transcript["validation_status"],
        "pairing_confidence_summary": transcript["pairing_confidence_summary"],
        "source_storage_summary": summarize_ai_conversation_sources(conversation_rows),
        "transcript_validation_checks": validation_checks,
        "conversation_candidates": conversation_rows,
        "transcript_pairs": transcript["pairs"],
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
