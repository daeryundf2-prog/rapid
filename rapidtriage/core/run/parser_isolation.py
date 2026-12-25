"""Failed parsers of a run: their error records and the ledger of every parser."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping

from ..collector_errors import (
    NEXT_ACTIONS_KO,
    classify_collector_error,
    parser_error_reason_summary,
)
from ..input_root import InputRoot

__all__ = [
    "build_parser_crash_isolation_ledger",
    "isolated_parser_error_payload",
    "isolated_parser_error_record",
]


def isolated_parser_error_payload(kind: str, *, input_root: InputRoot, exc: Exception) -> dict[str, object]:
    message = str(exc) or exc.__class__.__name__
    error_record = isolated_parser_error_record(kind, input_root=input_root, exc=exc, message=message)
    return {
        "command": "artifacts",
        "kind": kind,
        "root": str(input_root.root_path),
        "input_kind": input_root.kind,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "summary": {
            "artifact_count": 0,
            "artifact_type_counts": {},
            "parser_error_count": 1,
            **parser_error_reason_summary([error_record]),
        },
        "artifacts": [],
        "parser_errors": [error_record],
    }


def isolated_parser_error_record(
    kind: str,
    *,
    input_root: InputRoot,
    exc: Exception,
    message: str,
) -> dict[str, object]:
    error_type = exc.__class__.__name__
    error_hash = hashlib.sha256(
        json.dumps(
            {
                "kind": kind,
                "error_type": error_type,
                "message": message,
                "input_kind": input_root.kind,
            },
            sort_keys=True,
        ).encode("utf-8", "backslashreplace")
    ).hexdigest()
    reason = classify_collector_error(exc)
    record: dict[str, object] = {
        "kind": kind,
        "error_type": error_type,
        "message": message,
        "error_hash": error_hash,
        "isolated": True,
        "reason": reason,
        "crash_context": {
            "profile_version": "isolated-parser-crash-context-v1",
            "input_kind": input_root.kind,
            "root_sha256": hashlib.sha256(str(input_root.root_path).encode("utf-8", errors="replace")).hexdigest(),
            "parser_kind": kind,
            "failed_stage_status": "failed-isolated",
            "run_continuation_expected": True,
        },
        "review_hint": "Treat this parser output as incomplete and validate the source with a trusted parser before reporting.",
    }
    action = NEXT_ACTIONS_KO.get(reason)
    if action:
        record["next_action"] = action
    return record


def build_parser_crash_isolation_ledger(
    *,
    artifact_payloads: Mapping[str, Mapping[str, object]],
    scheduler_manifest: Mapping[str, object],
) -> dict[str, object]:
    errors: list[dict[str, object]] = []
    for kind, payload in sorted(artifact_payloads.items()):
        for error in payload.get("parser_errors", []) if isinstance(payload.get("parser_errors"), list) else []:
            if not isinstance(error, Mapping):
                continue
            errors.append(
                {
                    "kind": kind,
                    "error_type": str(error.get("error_type") or ""),
                    "error_hash": str(error.get("error_hash") or ""),
                    "isolated": bool(error.get("isolated")),
                    "failed_stage_status": str(
                        (error.get("crash_context") if isinstance(error.get("crash_context"), Mapping) else {}).get(
                            "failed_stage_status",
                            "failed-isolated",
                        )
                    ),
                }
            )
    scheduler_events = scheduler_manifest.get("events") if isinstance(scheduler_manifest.get("events"), list) else []
    parser_statuses = [
        {
            "kind": str(event.get("kind") or ""),
            "status": str(event.get("status") or ""),
            "output_path": str(event.get("output_path") or ""),
            "parser_error_count": int(event.get("parser_error_count") or 0),
            "error_hashes": [str(value) for value in event.get("error_hashes", [])]
            if isinstance(event.get("error_hashes"), list)
            else [],
        }
        for event in scheduler_events
        if isinstance(event, Mapping)
    ]
    error_hashes = sorted({str(error.get("error_hash") or "") for error in errors if error.get("error_hash")})
    return {
        "scheduled_parser_count": int(scheduler_manifest.get("scheduled_count") or len(parser_statuses) or len(artifact_payloads)),
        "isolated_error_count": len(errors),
        "error_hashes": error_hashes,
        "parser_statuses": parser_statuses,
        "isolated_errors": errors,
        # WHY: a run without a failed parser gives no evidence that a run continues after one.
        "run_continuation_verified": any(row["parser_error_count"] == 0 for row in parser_statuses) if errors else None,
    }
