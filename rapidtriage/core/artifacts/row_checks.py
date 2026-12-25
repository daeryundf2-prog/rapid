"""What the rows of a collection say about skips, errors and changed sources."""

from __future__ import annotations

import errno
from collections import Counter
from collections.abc import Iterator, Mapping
from pathlib import Path

from .. import collection_index
from ..collector_errors import NEXT_ACTIONS_KO, classify_row_parser_error


def observe_skipped_row(row: object, skip_reasons: Counter[str]) -> None:
    """Count rows a provider marked ``skipped`` (missing dependency etc.)."""
    if not isinstance(row, dict):
        return
    details = row.get("details") if isinstance(row.get("details"), dict) else {}
    status = details.get("collection_status") or details.get("status") or row.get("collection_status")
    if status == "skipped":
        skip_reasons[str(details.get("skip_reason") or row.get("skip_reason") or "skipped")] += 1


MAX_ROW_PARSER_ERRORS_LISTED = 200


def observe_parser_error_row(row: object, parser_errors: list[dict[str, object]], *, kind: str) -> bool:
    """Provider rows flagged ``parser_error: true`` (e.g. browser-parse-error)
    count as parser errors. Return whether an unreadable range left the source incomplete."""
    if not isinstance(row, dict):
        return False
    details = row.get("details") if isinstance(row.get("details"), dict) else {}
    if row.get("parser_error") is not True and details.get("parser_error") is not True:
        return False
    reason = classify_row_parser_error(details)
    entry: dict[str, object] = {
        "kind": kind,
        "collector": str(row.get("provider") or kind),
        "error_type": str(details.get("error_type") or row.get("artifact_type") or "parser-error-row"),
        "message": str(details.get("error") or details.get("message") or details.get("reason") or "parser_error row"),
        "path": str(row.get("path") or ""),
        "source": "row",
        "reason": reason,
    }
    if reason in NEXT_ACTIONS_KO:
        entry["next_action"] = NEXT_ACTIONS_KO[reason]
    if len([item for item in parser_errors if item.get("source") == "row"]) < MAX_ROW_PARSER_ERRORS_LISTED:
        parser_errors.append(entry)
    else:
        # Past the listed rows only counts are kept, per reason (the summary and
        # its next actions read them), on the last entry.
        absorbing = parser_errors[-1]
        absorbing["truncated_row_errors"] = int(absorbing.get("truncated_row_errors") or 0) + 1
        by_reason = absorbing.setdefault("truncated_row_error_reasons", {})
        by_reason[reason] = int(by_reason.get(reason) or 0) + 1
    return details.get("collection_status") == UNREADABLE_PARTIAL_STATUS


def count_parser_errors(parser_errors: list[dict[str, object]]) -> int:
    return len(parser_errors) + sum(int(item.get("truncated_row_errors") or 0) for item in parser_errors)


def skipped_row_summary(skip_reasons: Counter[str]) -> dict[str, object]:
    if not skip_reasons:
        return {}
    return {"skipped_row_count": sum(skip_reasons.values()), "skip_reasons": dict(skip_reasons)}


MAX_COVERAGE_NOTES = 10


class CoverageNotes:
    """``reason_ko`` of the rows that say a source was not read, or not read whole, for the step's notes."""

    def __init__(self) -> None:
        self._notes: list[str] = []
        self._unlisted = 0

    def observe(self, row: object) -> None:
        if not isinstance(row, dict) or row.get("artifact_type") != "collection-error":
            return
        details = row.get("details")
        reason = details.get("reason_ko") if isinstance(details, dict) else None
        if not reason:
            return
        if len(self._notes) < MAX_COVERAGE_NOTES:
            self._notes.append(f"{row.get('path')} — {reason}")
        else:
            self._unlisted += 1

    def notes(self) -> list[str]:
        if not self._unlisted:
            return list(self._notes)
        return [*self._notes, f"읽지 못했거나 일부만 읽은 항목이 {self._unlisted}건 더 있습니다. collection-error 행에서 확인하세요."]


def collector_disclosure(collector: object, coverage: CoverageNotes) -> dict[str, object]:
    """Provider self-disclosure set during ``collect()`` (parser-quality r1).

    ``collection_notes`` (Korean reasons, e.g. why a provider found nothing),
    ``export_roots`` / ``acquisition_roots`` (recognized export signatures),
    ``phone_sources`` / ``read_sources`` / ``unread_containers`` (``core.phone_sources``)
    and a row-level ``skipped`` status (missing dependency) surface in the
    kind summary so a 0-row provider explains itself.
    """
    disclosure: dict[str, object] = {}
    for key in ("collection_notes", "export_roots", "acquisition_roots", "phone_sources", "read_sources", "unread_containers"):
        value = getattr(collector, key, None)
        if isinstance(value, (list, tuple)) and value:
            disclosure[key] = [str(item) for item in value]
    if notes := coverage.notes():
        disclosure["collection_notes"] = [*disclosure.get("collection_notes", []), *notes]
    return disclosure


def _provider_header(collector: object) -> dict[str, object]:
    return {
        "name": str(collector.name),  # type: ignore[attr-defined]
        "description": str(collector.description),  # type: ignore[attr-defined]
        "target_platform": str(collector.target_platform),  # type: ignore[attr-defined]
        "supported": bool(collector.supported()),  # type: ignore[attr-defined]
    }


# WHY: an error (an unreadable path, a damaged file) ended the collection, but the evidence rows found before it are
# kept: on a live Windows system another user's profile, ``C:\Windows\Prefetch`` and locked hives are
# routinely unreadable, and dropping the whole collector loses real evidence.
UNREADABLE_PARTIAL_STATUS = "unreadable-partial"


def _artifact_source_paths(row: dict, details: Mapping) -> Iterator[object]:
    yield details.get("source_path")
    yield details.get("source_file")
    yield row.get("path")
    if details.get("paired_payload_kind") == "file":
        yield details.get("paired_payload_path")
    for key in ("transcript_sidecars", "preview_sidecars", "codec_metadata_sidecars"):
        sidecars = details.get(key)
        if isinstance(sidecars, (list, tuple)):
            for sidecar in sidecars:
                if isinstance(sidecar, Mapping):
                    yield sidecar.get("path")
    for key in ("ocr_sidecar", "translation_sidecar"):
        sidecar = details.get(key)
        if isinstance(sidecar, Mapping):
            yield sidecar.get("source_path")


def checked_artifact_row(row: object, *, indexed: bool) -> object:
    """Replace derived fields if a provider's source changed before publication."""
    if not indexed or not isinstance(row, dict):
        return row
    details = row.get("details")
    details = details if isinstance(details, Mapping) else {}
    seen: set[str] = set()
    for source in _artifact_source_paths(row, details):
        if not isinstance(source, str) or source in seen or not Path(source).is_absolute():
            continue
        seen.add(source)
        reason = collection_index.collection_error_for(Path(source))
        if reason:
            return {
                "provider": row.get("provider"),
                "artifact_type": "collection-error",
                "path": source,
                "supported": row.get("supported"),
                # ChangedDuringCollectionError carries EIO. Keep that classification
                # when a source change is reported as a row instead of raised.
                "details": {
                    "source_path": source, "parser_error": True, "reason": reason, "errno": errno.EIO,
                    "collection_status": UNREADABLE_PARTIAL_STATUS,
                },
            }
    return row
