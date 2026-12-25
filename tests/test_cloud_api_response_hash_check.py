"""The cloud API "response-hashes-or-dry-run" check fails a live collection that collected no response."""

from __future__ import annotations

import pytest

from rapidtriage.core.cloud_api.review import cloud_api_validation_matrix


def _passed(summary: dict[str, object]) -> bool:
    matrix = {row["id"]: row for row in cloud_api_validation_matrix(summary, {"headers_redacted": True})}
    return bool(matrix["response-hashes-or-dry-run"]["passed"])


@pytest.mark.parametrize(
    ("summary", "expected"),
    [
        ({"dry_run": False, "collected_count": 0, "error_count": 3}, False),
        ({"dry_run": False, "collected_count": 2}, True),
        ({"dry_run": True, "collected_count": 0}, True),
    ],
)
def test_response_hash_check_needs_a_collected_response_or_dry_run(summary: dict[str, object], expected: bool) -> None:
    assert _passed(summary) is expected
