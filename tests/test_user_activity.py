"""Unit tests for 사용자 행위 aggregation (rapidtriage/core/user_activity.py): synthetic rows only."""

from __future__ import annotations

import re
import unittest
from collections.abc import Mapping
from pathlib import Path

from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.user_activity import (
    ACTION_CATEGORY_ORDER,
    ARTIFACT_ACTION_MAP,
    DOCUMENT_OPEN,
    LOGON,
    PROGRAM_EXECUTION,
    WEB_VISIT,
    aggregate_user_activity,
    build_sid_name_map,
    classify_row,
    classify_user,
    display_name,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
WINDOWS_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "rapidtriage" / "windows_artifacts"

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

    def test_examiner_home_folder_is_never_the_evidence_user(self):
        root = "/Users/examiner/cases/c1/evidence"
        hive = {"source_path": f"{root}/C/Windows/System32/config/SYSTEM"}
        self.assertEqual(classify_user(hive, root), ("", False, ""))
        profile = {"source_path": f"{root}/C/Users/alice/NTUSER.DAT"}
        self.assertEqual(classify_user(profile, root)[:2], ("alice", True))
        windows_root = r"C:\Users\examiner\evidence"
        system = {"source_path": windows_root + r"\C\Windows\Prefetch\A.pf"}
        self.assertEqual(classify_user(system, windows_root), ("", False, ""))
        home = {"source_path": str(Path.home() / "export" / "x.pf")}
        self.assertEqual(classify_user(home), ("", False, ""))

    def test_recycle_bin_folder_sid_names_the_deleting_account(self):
        self.assertEqual(classify_user({"sid_hint": "S-1-5-21-1-2-3-1001"})[:2], ("S-1-5-21-1-2-3-1001", True))
        self.assertEqual(classify_user({"sid_hint": "$Recycle.Bin"}), ("", False, ""))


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
        row = {"details": {"shell_path": r"C:\Users\alice\Documents", "timestamp": "2024-01-01T00:00:00Z"}}
        activity = classify_row("shellbag-entry", "windows-shellbags", row)
        self.assertIsNotNone(activity)
        self.assertEqual(activity.action, DOCUMENT_OPEN)
        self.assertEqual(activity.target, r"C:\Users\alice\Documents")
        self.assertEqual(activity.time, "2024-01-01T00:00:00Z")

    def test_every_mapped_field_is_one_the_collectors_write(self):
        # WHY: a mapped name no collector writes leaves the 시각/대상 column silently empty.
        sources = "\n".join(
            path.read_text(encoding="utf-8") for path in (REPO_ROOT / "rapidtriage" / "artifacts" / "windows").glob("*.py")
        )
        for kind, rules in ARTIFACT_ACTION_MAP.items():
            for artifact_type, entry in rules.items():
                for rule in entry.values() if isinstance(entry, Mapping) else (entry,):
                    for name in (*rule.time_fields, *rule.target_fields, *rule.app_fields):
                        with self.subTest(kind=kind, artifact_type=artifact_type, field=name):
                            self.assertRegex(sources, rf'"{re.escape(name)}"')

    def test_collected_rows_carry_time_and_target(self):
        expected = {
            "browser": {"browser-history": 4, "browser-download": 2},
            "windows-prefetch": {"prefetch-file": 1},
            "eventlog": {"eventlog-logon-session": 1},
        }
        for kind, counts in expected.items():
            payload = run_artifact_collection(WINDOWS_FIXTURE, kind=kind, use_cache=False)
            seen: dict[str, int] = {}
            for row in payload["artifacts"]:
                activity = classify_row(row["artifact_type"], kind, row, str(payload["root"]))
                if activity is None:
                    continue
                seen[row["artifact_type"]] = seen.get(row["artifact_type"], 0) + 1
                with self.subTest(kind=kind, artifact_type=row["artifact_type"]):
                    self.assertTrue(activity.time)
                    self.assertTrue(activity.target)
            with self.subTest(kind=kind):
                self.assertEqual(seen, counts)

    def test_file_times_of_shimcache_and_amcache_are_not_run_times(self):
        details = {"executable_path": r"C:\Tools\a.exe", "timestamp": "2020-01-01T00:00:00Z"}
        for artifact_type in ("shimcache-schema-entry", "amcache-schema-row"):
            activity = classify_row(artifact_type, "windows-execution", {"details": details})
            self.assertEqual((activity.time, activity.target), ("", r"C:\Tools\a.exe"))
            self.assertIn("실행 시각 아님", activity.basis)
        run = classify_row("bam-schema-entry", "windows-execution", {"details": details})
        self.assertEqual(run.time, "2020-01-01T00:00:00Z")

    def test_registry_rows_follow_their_key_family(self):
        def action(category: str) -> str | None:
            row = {"details": {"user_activity_category": category, "activity_value": "x", "timestamp": "t"}}
            activity = classify_row("registry-user-activity", "windows-registry", row)
            return activity and activity.action

        self.assertEqual(action("recent-document"), DOCUMENT_OPEN)
        self.assertEqual(action("run-dialog-mru"), PROGRAM_EXECUTION)
        self.assertEqual(action("typed-url"), WEB_VISIT)
        for category in ("persistence", "wordwheel-query", "clipboard-history", "shellbag"):
            self.assertIsNone(action(category))

    def test_setupapi_time_keeps_its_undetermined_zone(self):
        details = {"first_install_at": "2024-01-02T09:00:00", "usb_instance_id": "USB\\VID_1&PID_2\\S"}
        activity = classify_row("usb-setupapi-device", "windows-system", {"details": details})
        row = aggregate_user_activity([activity], {})["rows"][0]
        self.assertEqual((row["time"], row["time_zone"]), ("2024-01-02T09:00:00", "local-unknown"))


class AggregateUserActivityTests(unittest.TestCase):
    """Two users: alice is attributed directly (eventlog TargetUserName + profile-path shellbag),
    bob is attributed only by a path heuristic (inferred), plus one SID-only logon row."""

    def setUp(self):
        self.sid_name_map = build_sid_name_map(ACCOUNT_ROWS)
        self.rows = [
            classify_row(
                "eventlog-logon-session",
                "eventlog",
                {"details": {"target_user_name": "alice", "started_at": "2024-01-01T09:00:00Z", "logon_type": "2"}},
            ),
            classify_row(
                "shellbag-entry",
                "windows-shellbags",
                {
                    "details": {
                        "shell_path": r"C:\Users\alice\Documents",
                        "timestamp": "2024-01-01T09:05:00Z",
                        "user_name": "alice",
                    }
                },
            ),
            classify_row(
                "browser-history",
                "browser",
                {
                    "details": {
                        "inferred_user_hint": "bob",
                        "url": "https://example.com",
                        "timestamp": "2024-01-01T10:00:00Z",
                        "browser": "Chrome",
                    }
                },
            ),
            # WHY: SID-only logon artifact row with no resolvable name in the account map.
            classify_row(
                "eventlog-logon-session",
                "eventlog",
                {"details": {"target_user_name": "S-1-5-21-9-9-9-9999", "started_at": "2024-01-01T11:00:00Z"}},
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
