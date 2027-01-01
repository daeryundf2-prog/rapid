import json

import pytest

from rapidtriage.core.rules import annotate_artifacts_payload, parse_rule_set
from rapidtriage.core.timeline import run_timeline


def save(path, payload):
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("details", "condition", "match"),
    [
        (
            {"sent_at": "2025-03-05T00:00:00", "sent_at_timezone": "local-unknown"},
            {"date_on": "2025-03-05"},
            False,
        ),
        (
            {"password_last_changed_on": "2025-03-05"},
            {"date_before": "2025-03-05T00:01:00Z"},
            False,
        ),
        ({"password_last_changed_on": "2025-03-05"}, {"date_before": "2025-03-05"}, True),
        ({"sent_at": "2025-03-05T09:00:00Z"}, {"date_before": "2025-03-05"}, False),
        *[
            (
                {"sent_at": f"2025-03-05T00:00:00.000000{digit}Z"},
                dict.fromkeys(
                    ["date_before", "date_after"], "2025-03-05T00:00:00.0000002Z"
                ),
                digit == 2,
            )
            for digit in (1, 2, 3)
        ],
    ],
)
def test_rule_time_precision(tmp_path, details, condition, match):
    rules = parse_rule_set(
        tmp_path / "rule.json", json.dumps({"rules": [{"id": "date", **condition}]})
    )
    row = {
        "artifact_type": "email-message"
        if "sent_at" in details
        else "linux-user-profile",
        "details": details,
    }
    payload = {"command": "artifacts", "artifacts": [row]}
    source = save(tmp_path / "rows", payload)
    annotate_artifacts_payload(payload, rules)
    (event,) = run_timeline(root=tmp_path, artifacts_inputs=[source], rule_set=rules)[
        "events"
    ]
    assert [
        bool(item.get("matched_rules")) for item in (payload["artifacts"][0], event)
    ] == [match, match]
