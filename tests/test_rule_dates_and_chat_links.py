"""Hunt 8 (memory and network) review regressions. Synthetic inputs only."""

from __future__ import annotations

import json
import unittest
from pathlib import Path


class RuleDateZoneTests(unittest.TestCase):
    """R-1: a date condition reads a time in the zone the timeline gives it; an unknown zone matches only when every zone does."""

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
        # WHY: the declared zone of the sent_at timestamp is "" (undetermined) even without the row label.
        self.assertEqual(self.matched("email-message", {"sent_at": "2024-03-01T23:30:00"}, {"after": "2024-03-01T20:00:00+00:00"}), ["undated"])

    def test_unknown_zone_is_settled_by_every_zone_and_else_counted(self) -> None:
        from rapidtriage.core.rules import (
            StreamingTimelineAnnotator,
            annotate_artifacts_payload,
            date_undecided_message,
            parse_rule_set,
        )

        rules = parse_rule_set(Path("rules.json"), json.dumps([
            {"id": "certain", "date": {"after": "2023-01-01", "before": "2030-01-01"}},
            {"id": "missed", "date": {"after": "2026-05-03"}},
            {"id": "close", "date": {"after": "2026-05-01T09:00:00Z"}},
            {"id": "close-other-text", "keyword": "absent", "date": {"after": "2026-05-01T09:00:00Z"}},
            {"id": "day", "date": {"on": "2026-05-01"}},
        ]))
        local = {"timestamp": "2026-05-01T10:00:00", "timestamp_timezone": "local-unknown"}
        rows = {"artifacts": [{"artifact_type": "mobile-message", "path": "a", "details": dict(local)} for _ in range(2)]}
        events = {"events": [{"timestamp": "2026-05-01T10:00:00", "timezone": "local-unknown", "source": "a", "details": {}} for _ in range(2)]}
        annotate_artifacts_payload(rows, rules)
        annotator = StreamingTimelineAnnotator(rules)
        for event in events["events"]:
            annotator.annotate(event)
        annotator.apply(events)
        for payload, name in ((rows, "artifacts"), (events, "events")):
            with self.subTest(name):
                self.assertEqual([row["matched_rules"] for row in payload[name]], [["certain"]] * 2)
                self.assertEqual(payload["rule_set"]["date_undecided"], [{"rule": "close", "count": 2}, {"rule": "day", "count": 2}])
                self.assertIn("close: 2건", date_undecided_message(payload))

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


class ChatLinkLabelTests(unittest.TestCase):
    """R-2: the label of a chat link "<url|label>" is not part of a URL with parentheses, on either span path."""

    def test_label_after_parentheses_is_cut(self) -> None:
        from collections import Counter

        from rapidtriage.core.indicators.extraction import (
            collect_indicators_from_text,
        )

        text = "<https://en.wikipedia.org/wiki/Foo_(bar)|Foo> and https://example.org/a_(b)|c"
        start = text.index("https")
        # WHY: the worker (scan.rs) ends the byte span of a labelled URL at "(", as URL_RE does.
        rust_spans = [(0, start, text.index("(")), (0, text.index("https://example"), text.index("(b)"))]
        for spans in (None, rust_spans):
            with self.subTest(spans=spans):
                accumulator: dict = {}
                collect_indicators_from_text(text, accumulator, source={}, max_sources_per_indicator=5, rejections=Counter(), spans=spans)
                urls = sorted(row["value"] for (kind, _), row in accumulator.items() if kind == "url")
                # WHY: without "<" before it, "|" stays part of the URL in the evidence as before.
                self.assertEqual(urls, ["https://en.wikipedia.org/wiki/Foo_(bar)", "https://example.org/a_(b)|c"])
