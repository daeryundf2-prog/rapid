"""Unit tests for 사용자 행위 aggregation (rapidtriage/core/user_activity.py): synthetic rows only."""

from __future__ import annotations

import unittest

from rapidtriage.core.user_activity import (
    ACTION_CATEGORY_ORDER,
    DOCUMENT_OPEN,
    LOGON,
    WEB_VISIT,
    aggregate_user_activity,
    build_sid_name_map,
    classify_row,
    classify_user,
    display_name,
)

# WHY: Synthetic rows only, shaped like the real windows-os-account artifact schema.
ACCOUNT_ROWS = [
    {
        "artifact_type": "windows-user-profile",
        "details": {"user_name": "alice", "profile_sid": "S-1-5-21-1-2-3-1001"},
    },
    {
        "artifact_type": "windows-sam-account-candidate",
        "details": {"user_name_candidate": "bob", "sid": "S-1-5-21-1-2-3-1002"},
    },
]


class ClassifyUserTests(unittest.TestCase):
    def test_direct_from_eventlog_target_user_name(self):
        # WHY: TargetUserName on a logon event is the artifact's own evidence of who logged on.
        user, direct, basis = classify_user({"target_user_name": "alice"})
        self.assertEqual(user, "alice")
        self.assertTrue(direct)
        self.assertEqual(basis, "target_user_name")

    def test_direct_from_profile_path_heuristic(self):
        # WHY: A per-user profile path is itself artifact evidence naming the owning account.
        user, direct, basis = classify_user({"source_path": r"C:\Users\carol\Desktop\report.docx"})
        self.assertEqual(user, "carol")
        self.assertTrue(direct)
        self.assertEqual(basis, "per-user profile path")

    def test_sid_only_with_no_resolvable_name(self):
        # WHY: A raw SID with no profile/account hint is still a direct artifact attribution;
        # only its display name substitution depends on the SID->name map being built elsewhere.
        user, direct, _basis = classify_user({"user_sid": "S-1-5-21-9-9-9-9999"})
        self.assertEqual(user, "S-1-5-21-9-9-9-9999")
        self.assertTrue(direct)

    def test_inferred_from_heuristic_hint(self):
        # WHY: No artifact field names the user directly, so the row is 추정, not 직접.
        user, direct, basis = classify_user({"inferred_user_hint": "dave"})
        self.assertEqual(user, "dave")
        self.assertFalse(direct)
        self.assertIn("추정", basis)

    def test_no_user_hint_at_all(self):
        user, direct, basis = classify_user({})
        self.assertEqual(user, "")
        self.assertFalse(direct)
        self.assertEqual(basis, "")


class SidNameMapTests(unittest.TestCase):
    def test_maps_resolvable_sids_to_account_names(self):
        mapping = build_sid_name_map(ACCOUNT_ROWS)
        self.assertEqual(mapping["S-1-5-21-1-2-3-1001"], "alice")
        self.assertEqual(mapping["S-1-5-21-1-2-3-1002"], "bob")

    def test_display_name_substitutes_known_sid_never_shows_raw_sid(self):
        mapping = build_sid_name_map(ACCOUNT_ROWS)
        self.assertEqual(display_name("S-1-5-21-1-2-3-1001", mapping), "alice")

    def test_display_name_falls_back_to_raw_value_when_unresolved(self):
        mapping = build_sid_name_map(ACCOUNT_ROWS)
        self.assertEqual(display_name("S-1-5-21-9-9-9-9999", mapping), "S-1-5-21-9-9-9-9999")


class ClassifyRowTests(unittest.TestCase):
    def test_unmapped_artifact_type_is_not_user_activity(self):
        self.assertIsNone(classify_row("amcache-hive", "windows-execution", {"details": {}}))

    def test_known_type_maps_to_its_action_category(self):
        row = {"details": {"folder_path": r"C:\Users\alice\Documents", "last_write_time": "2024-01-01T00:00:00Z"}}
        activity = classify_row("shellbag-entry", "windows-shellbags", row)
        self.assertIsNotNone(activity)
        self.assertEqual(activity.action, DOCUMENT_OPEN)
        self.assertEqual(activity.target, r"C:\Users\alice\Documents")


class AggregateUserActivityTests(unittest.TestCase):
    """Two users: alice is attributed directly (eventlog TargetUserName + profile-path shellbag),
    bob is attributed only by a path heuristic (inferred), plus one SID-only logon row."""

    def setUp(self):
        self.sid_name_map = build_sid_name_map(ACCOUNT_ROWS)
        self.rows = [
            classify_row(
                "eventlog-logon-session",
                "eventlog",
                {"details": {"target_user_name": "alice", "logon_time": "2024-01-01T09:00:00Z", "logon_type": "2"}},
            ),
            classify_row(
                "shellbag-entry",
                "windows-shellbags",
                {"details": {"folder_path": r"C:\Users\alice\Documents", "last_write_time": "2024-01-01T09:05:00Z"}},
            ),
            classify_row(
                "browser-history",
                "browser",
                {
                    "details": {
                        "inferred_user_hint": "bob",
                        "url": "https://example.com",
                        "visit_time": "2024-01-01T10:00:00Z",
                        "browser": "Chrome",
                    }
                },
            ),
            # WHY: SID-only logon artifact row with no resolvable name in the account map.
            classify_row(
                "eventlog-logon-session",
                "eventlog",
                {"details": {"target_user_name": "S-1-5-21-9-9-9-9999", "logon_time": "2024-01-01T11:00:00Z"}},
            ),
        ]
        self.assertTrue(all(row is not None for row in self.rows))

    def test_every_category_listed_including_zero_count(self):
        result = aggregate_user_activity(self.rows, self.sid_name_map)
        ids = [item["id"] for item in result["categories"]]
        self.assertEqual(ids, list(ACTION_CATEGORY_ORDER))
        zero_categories = [item for item in result["categories"] if item["id"] not in (LOGON, DOCUMENT_OPEN, WEB_VISIT)]
        self.assertTrue(all(item["count"] == 0 for item in zero_categories))

    def test_chip_counts_split_direct_and_inferred(self):
        result = aggregate_user_activity(self.rows, self.sid_name_map)
        by_id = {item["id"]: item for item in result["categories"]}
        self.assertEqual(by_id[LOGON]["count"], 2)
        self.assertEqual(by_id[LOGON]["direct_count"], 2)
        self.assertEqual(by_id[LOGON]["inferred_count"], 0)
        self.assertEqual(by_id[WEB_VISIT]["count"], 1)
        self.assertEqual(by_id[WEB_VISIT]["direct_count"], 0)
        self.assertEqual(by_id[WEB_VISIT]["inferred_count"], 1)

    def test_sid_substituted_with_account_name_in_grid_rows(self):
        result = aggregate_user_activity(self.rows, self.sid_name_map, action=LOGON)
        users = {row["user"] for row in result["rows"]}
        self.assertIn("alice", users)

    def test_sid_only_row_keeps_raw_sid_when_unresolved(self):
        result = aggregate_user_activity(self.rows, self.sid_name_map, action=LOGON)
        sid_row = next(row for row in result["rows"] if row["user"] == "S-1-5-21-9-9-9-9999")
        self.assertEqual(sid_row["user_sid"], "S-1-5-21-9-9-9-9999")
        self.assertTrue(sid_row["direct"])

    def test_filter_by_user_and_action(self):
        result = aggregate_user_activity(self.rows, self.sid_name_map, user="alice")
        self.assertTrue(all(row["user"] == "alice" for row in result["rows"]))
        result2 = aggregate_user_activity(self.rows, self.sid_name_map, action=WEB_VISIT)
        self.assertEqual(len(result2["rows"]), 1)
        self.assertEqual(result2["rows"][0]["basis"], "휴리스틱 추정(경로 패턴)")


if __name__ == "__main__":
    unittest.main()
