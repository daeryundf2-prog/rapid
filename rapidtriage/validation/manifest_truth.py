from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from rapidtriage.validation.json_fields import int_or_none, string_or_none
from rapidtriage.validation.known_answer_types import JsonObject
from rapidtriage.validation.observed_results import ObservedItem


# WHY: two tools that agree on a result the truth manifest rules out are both wrong (trusted-tool-diff-protocol.md,
# "Diff Categories"); an "error" result never shows that evidence was listed or correctly left unrecovered.
STATUSES_MEETING_TRUTH: Final = {
    "must_list_metadata": frozenset({"listed_metadata", "partial", "recovered"}),
    "must_not_recover": frozenset({"not_found", "listed_metadata", "unsupported"}),
    "expected_unsupported": frozenset({"unsupported"}),
    "expected_inconclusive": frozenset({"inconclusive"}),
}


@dataclass(frozen=True, slots=True)
class ExpectedTruthIssue:
    category: str
    severity: str
    reviewer_action: str
    message: str


def expected_truth_issue(
    rapid_item: ObservedItem,
    trusted_item: ObservedItem,
    expected_item: JsonObject,
) -> ExpectedTruthIssue | None:
    expected_recovery = string_or_none(expected_item, "expected_recovery")
    if expected_recovery != "must_recover_byte_exact":
        return None

    expected_item_id = string_or_none(expected_item, "item_id")
    if expected_item_id is not None and (rapid_item.item_id != expected_item_id or trusted_item.item_id != expected_item_id):
        return _issue("METADATA_MISMATCH", "observed item_id differs from manifest truth")

    if rapid_item.observed_status != "recovered" or trusted_item.observed_status != "recovered":
        return _issue("METADATA_MISMATCH", "observed status differs from byte-exact manifest truth")

    expected_sha256 = normalized_sha256(string_or_none(expected_item, "sha256"))
    if expected_sha256 is not None and (
        normalized_sha256(rapid_item.sha256) != expected_sha256 or normalized_sha256(trusted_item.sha256) != expected_sha256
    ):
        return _issue("HASH_MISMATCH", "observed sha256 differs from manifest truth")

    expected_size = int_or_none(expected_item, "size_bytes")
    if expected_size is not None and (rapid_item.size_bytes != expected_size or trusted_item.size_bytes != expected_size):
        return _issue("METADATA_MISMATCH", "observed size differs from manifest truth")

    expected_mode = string_or_none(expected_item, "expected_recovery_mode")
    if expected_mode is not None and (rapid_item.recovery_mode != expected_mode or trusted_item.recovery_mode != expected_mode):
        return _issue("METADATA_MISMATCH", "observed recovery mode differs from manifest truth")

    return None


def normalized_sha256(value: str | None) -> str | None:
    """The digest in lower case: the schemas accept hexadecimal digits of either case."""
    return value.lower() if value is not None else None


def agreed_status_contradicts_truth(observed_status: str, expected_item: JsonObject) -> bool:
    """Whether a status both outputs report cannot meet the item's ``expected_recovery``."""
    allowed = STATUSES_MEETING_TRUTH.get(string_or_none(expected_item, "expected_recovery") or "")
    return allowed is not None and observed_status not in allowed


def _issue(category: str, message: str) -> ExpectedTruthIssue:
    return ExpectedTruthIssue(
        category=category,
        severity="critical",
        reviewer_action="review_required",
        message=message,
    )
