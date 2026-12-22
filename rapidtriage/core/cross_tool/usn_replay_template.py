"""Known-answer template for the USN state replay comparison."""

from __future__ import annotations

import csv
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from ..evidence_text import PLAIN_ERRORS
from .trusted_manifest import file_sha256

USN_STATE_REPLAY_TEMPLATE_COLUMNS = [
    "USN",
    "FRN",
    "RecordCursor",
    "Transition",
    "Timestamp",
    "PreviousPath",
    "NewPath",
    "FileName",
    "StateEffect",
    "ExpectedSource",
    "ReviewerNote",
]
USN_STATE_REPLAY_TEMPLATE_ROWS = [
    {
        "USN": "9001",
        "FRN": "41",
        "RecordCursor": "128",
        "Transition": "create",
        "Timestamp": "2026-01-02T03:04:00Z",
        "PreviousPath": "",
        "NewPath": r"C:\Users\alice\Desktop\case.txt",
        "FileName": "case.txt",
        "StateEffect": "set-current-path",
        "ExpectedSource": "known-answer-lab-note",
        "ReviewerNote": "Replace this example with a confirmed create transition from the validation corpus.",
    },
    {
        "USN": "9002",
        "FRN": "41",
        "RecordCursor": "208",
        "Transition": "rename-old-name",
        "Timestamp": "2026-01-02T03:04:05Z",
        "PreviousPath": r"C:\Users\alice\Desktop\case.txt",
        "NewPath": "",
        "FileName": "case.txt",
        "StateEffect": "record-previous-name",
        "ExpectedSource": "known-answer-lab-note",
        "ReviewerNote": "Pair with the following rename-new-name row by FRN/order.",
    },
    {
        "USN": "9003",
        "FRN": "41",
        "RecordCursor": "308",
        "Transition": "rename-new-name",
        "Timestamp": "2026-01-02T03:04:06Z",
        "PreviousPath": r"C:\Users\alice\Desktop\case.txt",
        "NewPath": r"C:\Users\alice\Desktop\renamed.txt",
        "FileName": "renamed.txt",
        "StateEffect": "replace-current-path",
        "ExpectedSource": "known-answer-lab-note",
        "ReviewerNote": "Confirm old/new path with the full FRN path cache or trusted replay export.",
    },
    {
        "USN": "9004",
        "FRN": "41",
        "RecordCursor": "408",
        "Transition": "delete",
        "Timestamp": "2026-01-02T03:05:00Z",
        "PreviousPath": r"C:\Users\alice\Desktop\renamed.txt",
        "NewPath": "",
        "FileName": "renamed.txt",
        "StateEffect": "remove-current-path",
        "ExpectedSource": "known-answer-lab-note",
        "ReviewerNote": "Confirm delete state using complete journal ordering, not a bounded preview alone.",
    },
]


def build_usn_state_replay_known_answer_template(*, include_examples: bool = True) -> dict[str, object]:
    rows = [dict(row) for row in USN_STATE_REPLAY_TEMPLATE_ROWS] if include_examples else []
    core = {
        "profile_version": "usn-state-replay-known-answer-template-v1",
        "purpose": "known-answer CSV template for validating RapidTriage bounded USN state replay transitions",
        "trusted_tool_name": "known-answer-state-replay",
        "backlog_items": [13, 14],
        "csv_columns": list(USN_STATE_REPLAY_TEMPLATE_COLUMNS),
        "row_count": len(rows),
        "rows": rows,
        "cross_tool_command_template": (
            "rapidtriage cross-tool-validate --rapid-output rapidtriage-filesystem.json "
            "--reference-output known-answer-state-replay=usn-state-replay-known-answer.csv "
            "--backlog-item 13 --min-overlap 1.0 --output usn-state-replay-cross-tool.json --json"
        ),
        "required_evidence": [
            "source evidence hash for the NTFS volume or image",
            "RapidTriage filesystem artifact output containing bounded_state_replay_preview.transitions",
            "known-answer replay CSV populated from an independent lab note or trusted replay export",
            "tool versions and command lines for all generated outputs",
            "independent reviewer signoff before report-grade use",
        ],
        "limitations": [
            "example rows are placeholders and must not be used as validation evidence",
            "state replay rows validate transition output only; full commercial-grade USN support still requires full FRN path cache, complete journal ordering, and large-journal pagination proof",
        ],
    }
    return {
        **core,
        "template_hash": hashlib.sha256(json.dumps(core, ensure_ascii=False, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest(),
    }


def write_usn_state_replay_known_answer_template(
    output: Path,
    *,
    include_examples: bool = True,
) -> dict[str, object]:
    output = output.expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    payload = build_usn_state_replay_known_answer_template(include_examples=include_examples)
    rows = payload.get("rows") if isinstance(payload.get("rows"), list) else []
    with output.open("w", encoding="utf-8-sig", errors=PLAIN_ERRORS, newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=USN_STATE_REPLAY_TEMPLATE_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            if isinstance(row, Mapping):
                writer.writerow(row)
    manifest = output.with_suffix(output.suffix + ".manifest.json")
    manifest_payload = {
        **payload,
        "csv_path": str(output),
        "csv_sha256": file_sha256(output),
    }
    manifest.write_text(json.dumps(manifest_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", errors="backslashreplace")
    return {
        **manifest_payload,
        "manifest_path": str(manifest),
        "manifest_sha256": file_sha256(manifest),
    }
