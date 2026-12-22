"""Comparison of mail rows with an export from a trusted tool."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from .._shared import sha256_text
from .constants import EMAIL_TRUSTED_DIFF_BLOCKER, EMAIL_TRUSTED_DIFF_TOOLS


def build_email_trusted_diff(
    rapid_rows: Iterable[Mapping[str, object]],
    trusted_rows: Iterable[Mapping[str, object]],
    *,
    trusted_tool: str,
    comparison_id: str = "email-mailbox-trusted-diff",
) -> dict[str, object]:
    rapid_index = {_email_diff_key(row): _email_diff_values(row) for row in rapid_rows}
    trusted_index = {_email_diff_key(row): _email_diff_values(row) for row in trusted_rows}
    rapid_index.pop("", None)
    trusted_index.pop("", None)
    missing_in_trusted = sorted(key for key in rapid_index if key not in trusted_index)
    unexpected_in_trusted = sorted(key for key in trusted_index if key not in rapid_index)
    mismatches: list[dict[str, object]] = []
    for key in sorted(set(rapid_index).intersection(trusted_index)):
        rapid = rapid_index[key]
        trusted = trusted_index[key]
        for field in (
            "source_format",
            "message_id",
            "subject",
            "from",
            "to",
            "date",
            "body_sha256",
            "attachment_count",
            "mailbox_name",
            "message_count",
        ):
            left = rapid.get(field)
            right = trusted.get(field)
            if left not in (None, "") and right not in (None, "") and str(left) != str(right):
                mismatches.append({"row_key": key, "field": field, "rapid": str(left), "trusted": str(right)})
    tool_key = trusted_tool.strip().lower()
    tool_accepted = tool_key in EMAIL_TRUSTED_DIFF_TOOLS
    status = (
        "pass"
        if tool_accepted
        and rapid_index
        and trusted_index
        and not missing_in_trusted
        and not unexpected_in_trusted
        and not mismatches
        else "fail"
    )
    return {
        "profile_version": "email-trusted-diff-v1",
        "comparison_id": comparison_id,
        "status": status,
        "blocker_id": "" if status == "pass" else EMAIL_TRUSTED_DIFF_BLOCKER,
        "trusted_tool": trusted_tool,
        "trusted_tool_accepted": tool_accepted,
        "accepted_trusted_tools": sorted(EMAIL_TRUSTED_DIFF_TOOLS),
        "rapid_row_count": len(rapid_index),
        "trusted_row_count": len(trusted_index),
        "matched_row_count": len(set(rapid_index).intersection(trusted_index)),
        "missing_in_trusted": missing_in_trusted[:200],
        "unexpected_in_trusted": unexpected_in_trusted[:200],
        "mismatched_fields": mismatches[:200],
        "evidence_summary": "Rapid email rows match trusted mailbox export rows" if status == "pass" else "Trusted mailbox export diff is missing or mismatched",
    }


def _email_diff_key(row: Mapping[str, object]) -> str:
    values = _email_diff_values(row)
    if values.get("message_id"):
        return f"message:{values['message_id']}"
    if values.get("mailbox_name"):
        return f"mailbox:{values.get('mailbox_name')}:{values.get('message_count', '')}"
    parts = [
        str(values.get("subject") or ""),
        str(values.get("from") or ""),
        str(values.get("to") or ""),
        str(values.get("date") or ""),
        str(values.get("source_index") or ""),
    ]
    return "message-fingerprint:" + sha256_text("|".join(parts))


def _email_diff_values(row: Mapping[str, object]) -> dict[str, object]:
    source = row.get("details") if isinstance(row.get("details"), Mapping) else row
    attachments = source.get("attachments") if isinstance(source.get("attachments"), list) else []
    return {
        "source_format": source.get("source_format"),
        "source_index": source.get("source_index"),
        "message_id": source.get("message_id"),
        "subject": source.get("subject"),
        "from": source.get("from"),
        "to": source.get("to"),
        "date": source.get("date"),
        "body_sha256": source.get("body_sha256"),
        "attachment_count": source.get("attachment_count", len(attachments)),
        "mailbox_name": source.get("mailbox_name"),
        "message_count": source.get("message_count"),
    }
