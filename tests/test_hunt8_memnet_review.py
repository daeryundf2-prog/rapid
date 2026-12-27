"""Hunt 8 (memory and network) review regressions. Synthetic inputs only."""

from __future__ import annotations

import json
import unittest
from pathlib import Path


class RuleDateZoneTests(unittest.TestCase):
    """R-1: a date condition reads a time in the zone the timeline gives it; a wall clock of unknown zone is no time."""

    @staticmethod
    def matched(artifact_type: str, details: dict, date: dict) -> list[str]:
        from rapidtriage.core.rules import annotate_artifacts_payload, parse_rule_set

        rules = parse_rule_set(
            Path("rules.json"),
            json.dumps([{"id": "dated", "domain": "evil-example.net", "date": date}, {"id": "undated", "domain": "evil-example.net"}]),
        )
        payload = {"artifacts": [{"artifact_type": artifact_type, "path": "a", "details": {**details, "note": "http://pay.evil-example.net/x"}}]}
        annotate_artifacts_payload(payload, rules)
        return sorted(payload["artifacts"][0].get("matched_rules") or [])

    def test_mail_time_of_unknown_zone_does_not_match_a_dated_rule(self) -> None:
        details = {"sent_at": "2024-03-01T23:30:00", "sent_at_timezone": "local-unknown"}
        self.assertEqual(self.matched("email-message", details, {"after": "2024-03-01T20:00:00+00:00"}), ["undated"])
        # The declared zone of sent_at is "" (undetermined) even without the row label.
        self.assertEqual(self.matched("email-message", {"sent_at": "2024-03-01T23:30:00"}, {"after": "2024-03-01T20:00:00+00:00"}), ["undated"])

    def test_mail_time_with_offset_matches(self) -> None:
        details = {"sent_at": "2024-03-01T23:30:00+09:00", "sent_at_timezone": "UTC"}
        self.assertEqual(self.matched("email-message", details, {"before": "2024-03-01T15:00:00+00:00"}), ["dated", "undated"])
        self.assertEqual(self.matched("email-message", details, {"after": "2024-03-01T15:00:00+00:00"}), ["undated"])

    def test_local_install_date_gives_way_to_utc_key_time(self) -> None:
        details = {"install_date": "2024-03-05", "key_last_written_at": "2024-01-02T03:04:05+00:00"}
        self.assertEqual(self.matched("windows-installed-program", details, {"on": "2024-01-02"}), ["dated", "undated"])
        self.assertEqual(self.matched("windows-installed-program", details, {"on": "2024-03-05"}), ["undated"])

    def test_row_zone_label_of_a_common_time_key_is_honoured(self) -> None:
        local = {"timestamp": "2024-03-01T23:30:00", "timestamp_timezone": "local-unknown"}
        self.assertEqual(self.matched("custom-row", local, {"on": "2024-03-01"}), ["undated"])
        offset = {"timestamp": "2024-03-01T23:30:00", "timestamp_timezone": "+09:00"}
        self.assertEqual(self.matched("custom-row", offset, {"before": "2024-03-01T15:00:00+00:00"}), ["dated", "undated"])
        self.assertEqual(self.matched("custom-row", {"timestamp": "2024-03-01T23:30:00"}, {"on": "2024-03-01"}), ["dated", "undated"])


if __name__ == "__main__":
    unittest.main()
