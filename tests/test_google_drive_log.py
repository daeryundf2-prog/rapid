"""The Google Drive client's text log (sync_log.log) as events and accounts; every line is synthetic."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.cloud_sync import CloudSyncClientsProvider
from rapidtriage.core.timeline.artifact_events import build_artifact_summary
from rapidtriage.core.triage_rules.cloud import UPLOAD_OPERATIONS

FOLDER = r"\\\\?\\C:\\Users\\kim\\Google Drive"
INODE = (3 << 48) | 4242
MD5 = "0123456789abcdef0123456789abcdef"


def line(clock: str, text: str, *, day: str = "2024-05-02", zone: str = "+0900", pid: int = 100) -> str:
    return f"{day} {clock},250 {zone} INFO pid={pid} 4004:LocalWatcher    common.aggregator:114 {text}\n"


def change(stage: str, direction: str, action: str, rest: str, *, kind: str = "ImmutableChange") -> str:
    head = {"done": "Worker successfully completed [", "start": "Worker starting on [", "seen": "--------> Received change "}[stage]
    return f"{head}{kind}(Direction.{direction}, Action.{action}, {rest}){']' if stage != 'seen' else ''}"


def collect(files: dict[str, str]) -> tuple[list[dict[str, object]], dict[str, object], dict[str, object]]:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp) / "Users" / "kim" / "AppData" / "Local" / "Google" / "Drive" / "user_default"
        base.mkdir(parents=True)
        for name, text in files.items():
            (base / name).write_bytes(text.encode("utf-8"))
        rows = list(CloudSyncClientsProvider().collect(Path(tmp)))
    details = {kind: [row.details for row in rows if row.artifact_type == kind] for kind in {row.artifact_type for row in rows}}
    return details.get("cloud-sync-event", []), details.get("cloud-sync-account", [{}])[0], details["cloud-sync-inventory"][0]


def brief(event: dict[str, object]) -> tuple[object, ...]:
    return event["operation"], event["sync_state"], str(event.get("item_path", "")).rsplit("\\", 1)[-1]


class GoogleDriveLogTests(unittest.TestCase):
    def test_account_upload_and_deletion_with_the_offset_of_each_line(self) -> None:
        local = f"local_id=LocalID(inode={INODE}L, volume='serial:1'), "
        named = f"{local}path=u'{FOLDER}', name=u'\\uacac\\uc801.xlsx', is_folder=False, modified=1714550000.5, size=2048, shared=False"
        raw = f"path=u'{FOLDER}\\\\\\uacac\\uc801.xlsx', time=1714613405.0, is_dir=False, ino={INODE}L, size=2048L, mtime=1714550000.5"
        log = (
            line("09:59:00", "Initializing User instance with new credentials. None")
            + line("10:00:00", "Initializing User instance with new credentials. kim@example.com")
            + "Sync root: \\\\?\\C:\\Users\\kim\\Google Drive\n"
            + line("10:00:01", "Initializing User instance with new credentials. kim@example.com")
            + line("10:30:05", f"--------> Received event RawEvent(CREATE, {raw}) None")
            + line("10:30:05", f"--------> Received event RawEvent(MODIFY, {raw}) None")
            + line("10:30:06", change("start", "UPLOAD", "CREATE", named))
            + line("10:30:07", f"Updating local entry {local}filename=x, checksum={MD5}, size=2048")
            + line("10:30:07", f"Adding Mapping {local}doc_id=0Bdoc-1")
            + line("10:30:08", change("done", "UPLOAD", "CREATE", named))
            + line("08:00:00", f"--------> Received event RawEvent(DELETE, {raw}) None", day="2024-05-03", zone="-0400")
            + line("08:01:00", "Sign out remove token success: True", day="2024-05-03", zone="-0400")
        )
        events, account, inventory = collect({"sync_log.log": log})

        self.assertEqual(
            [brief(event) for event in events],
            [
                ("sign-in", "completed", ""), ("local-create", "detected", "견적.xlsx"), ("upload", "completed", "견적.xlsx"),
                ("delete", "detected", "견적.xlsx"), ("sign-out", "completed", ""),
            ],
        )  # fmt: skip
        sign_in, created, upload, deleted, _sign_out = events
        self.assertEqual((sign_in["account"], sign_in["timestamp"]), ("kim@example.com", "2024-05-02T01:00:00.250000+00:00"))
        self.assertEqual((created["timestamp_kind"], created["size"]), ("local-change", 2048))
        self.assertEqual(upload["item_path"], "C:\\Users\\kim\\Google Drive\\견적.xlsx")
        self.assertEqual((upload["timestamp"], upload["timestamp_kind"]), ("2024-05-02T01:30:08.250000+00:00", "cloud-upload"))
        self.assertEqual((upload["size"], upload["file_modified_at"]), (2048, "2024-05-01T07:53:20.500000+00:00"))
        self.assertEqual((upload["content_hash"], upload["item_id"], upload["file_name"]), (MD5, "0Bdoc-1", "견적.xlsx"))
        self.assertEqual((upload["mft_entry"], upload["mft_sequence"], upload["actor"]), (4242, 3, "kim@example.com"))
        self.assertEqual(deleted["timestamp"], "2024-05-03T12:00:00.250000+00:00")
        self.assertEqual(deleted["content_hash"], MD5)
        offset = upload["source_offset"]
        self.assertIn("Worker successfully completed", log.encode("utf-8")[offset:].split(b"\n", 1)[0].decode("utf-8"))
        counted = [event for event in events if event["bulk_rule_eligible"]]
        self.assertEqual(counted, [upload])
        self.assertEqual([event for event in events if any(name in event["operation"] for name in UPLOAD_OPERATIONS)], [upload])

        self.assertEqual((account["account"], account["sync_root"]), ("kim@example.com", "C:\\Users\\kim\\Google Drive"))
        self.assertEqual(inventory["extra_counts"]["drive_log_lines_superseded"], 1)
        self.assertEqual(inventory["extra_counts"]["drive_log_lines_continuation"], 1)
        self.assertEqual(inventory["extra_counts"]["drive_log_lines_unparsed"], 0)

    def test_rename_batch_download_and_share(self) -> None:
        renamed = (
            f"local_id=LocalID(inode=7L, volume='serial:1'), path=u'{FOLDER}', name=u'a.txt', new_name=u'b.txt', "
            f"is_folder=False, old_path=u'{FOLDER}\\\\a.txt', size=0"
        )
        batch = "), ImmutableChange(Direction.UPLOAD, Action.CREATE, ".join(
            f"ino={number}, path=u'{FOLDER}', name={name}, parent_ino=9, is_folder=False, size={number}, hash=-1"
            for number, name in ((1, "u'one, two (1).txt'"), (2, "u\"it's.txt\""))
        )
        route = (
            "route=[CloudEntry(doc_id=D1,filename=팀,modified=1,size=None,shared=False),"
            "CloudEntry(doc_id=D2,filename=계획, 최종.pdf,modified=1,size=5,shared=False)]"
        )
        log = (
            line("10:00:00", change("seen", "UPLOAD", "RENAME", renamed, kind="FSChange"))
            + line("10:00:01", change("done", "UPLOAD", "CREATE", batch))
            + line("10:00:02", change("done", "DOWNLOAD", "CREATE", f"name=계획, 최종.pdf, {route}, rid=D2, is_folder=False, size=5"))
            + line("10:00:03", "Share Google document: C:\\Users\\kim\\Google Drive\\b.txt")
            + line("10:00:04", change("done", "DOWNLOAD", "CHANGE_ACL", "ino=1, name=b.txt, rid=D9, is_folder=False, shared=True"))
        )
        events, _account, _inventory = collect({"sync_log.log": log})
        rename, first, second, download, asked, shared = events
        self.assertEqual((rename["operation"], rename["item_path"]), ("rename", "C:\\Users\\kim\\Google Drive\\b.txt"))
        self.assertEqual(rename["previous_path"], "C:\\Users\\kim\\Google Drive\\a.txt")
        self.assertEqual([(event["item_path"].rsplit("\\", 1)[-1], event["size"]) for event in (first, second)], [("one, two (1).txt", 1), ("it's.txt", 2)])
        self.assertEqual((download["operation"], download["item_path"], download["size"]), ("download", "팀/계획, 최종.pdf", 5))
        self.assertEqual((asked["operation"], asked["sync_state"]), ("share", "requested"))
        self.assertEqual((shared["operation"], shared["shared"], shared["item_id"]), ("share", True, "D9"))

    def test_the_account_ends_with_the_sign_out_and_is_no_actor_of_cloud_changes(self) -> None:
        def deleted(clock: str, inode: int) -> str:
            return line(clock, f"--------> Received event RawEvent(DELETE, path=u'{FOLDER}\\\\{inode}.txt', time=1.0, ino={inode}L) None")

        cloud = "ino=8, name={}.txt, rid=D{}, is_folder=False, size=5"
        events, _account, _inventory = collect(
            {
                "sync_log.log": line("10:00:00", "Initializing User instance with new credentials. kim@example.com")
                + line("10:00:01", change("done", "DOWNLOAD", "CREATE", cloud.format(1, 1)))
                + line("10:00:02", change("done", "DOWNLOAD", "DELETE", cloud.format(2, 2)))
                + line("10:00:03", change("start", "DOWNLOAD", "CREATE", cloud.format(3, 3)))
                + line("10:00:04", "Signing Out")
                + deleted("10:00:05", 4)
                + line("10:00:06", "Sign out remove token success: True")
                + deleted("10:00:07", 5)
                + line("10:00:08", "Initializing User instance with new credentials. lee@example.com")
                + deleted("10:00:09", 6)
            }
        )
        kim, lee = "kim@example.com", "lee@example.com"
        self.assertEqual(
            [(*brief(event), event.get("account"), event.get("actor")) for event in events],
            [
                ("sign-in", "completed", "", kim, kim),
                ("download", "completed", "1.txt", kim, None),
                ("delete", "completed", "2.txt", kim, None),
                ("sign-out", "requested", "", kim, kim),
                ("delete", "detected", "4.txt", None, None),
                ("sign-out", "completed", "", kim, kim),
                ("delete", "detected", "5.txt", None, None),
                ("sign-in", "completed", "", lee, lee),
                ("delete", "detected", "6.txt", lee, lee),
                ("download", "started", "3.txt", kim, None),
            ],
        )

    def test_the_account_has_its_first_and_last_sign_in_and_the_finished_sign_out(self) -> None:
        log = "".join(
            line(clock, text, day=day, zone=zone, pid=pid) for clock, text, day, zone, pid in (
                ("10:00:00", "Initializing User instance with new credentials. kim@example.com", "2024-05-02", "+0900", 1),
                ("09:00:00", "Initializing User instance with new credentials. kim@example.com", "2024-05-04", "-0400", 2),
                ("09:01:00", "Signing Out", "2024-05-04", "-0400", 2),
                ("09:01:01", "Sign out remove token success: True", "2024-05-04", "-0400", 2),
            )
        )  # fmt: skip
        _events, account, _inventory = collect({"sync_log.log": log})
        self.assertEqual(
            [account[name] for name in ("first_seen_at", "last_signed_in_at", "sign_out_requested_at", "signed_out_at", "log_utc_offset")],
            [
                "2024-05-02T01:00:00.250000+00:00", "2024-05-04T13:00:00.250000+00:00", "2024-05-04T13:01:00.250000+00:00",
                "2024-05-04T13:01:01.250000+00:00", "+09:00, -04:00",
            ],
        )  # fmt: skip

    def test_a_share_is_joined_to_the_request_for_that_file_and_not_for_another_of_the_same_name(self) -> None:
        def upload(clock: str, inode: int, folder: str) -> str:
            named = f"ino={inode}, path=u'{FOLDER}\\\\{folder}', name=u'a.txt', is_folder=False, size=1"
            return line(clock, change("done", "UPLOAD", "CREATE", named))

        def request(clock: str, folder: str) -> str:
            return line(clock, f"Share Google document: C:\\Users\\kim\\Google Drive\\{folder}\\a.txt")

        shared = line("10:00:05", change("done", "DOWNLOAD", "CHANGE_ACL", "ino=1, name=a.txt, rid=D1, is_folder=False, shared=True"))
        requests = request("10:00:03", "one") + request("10:00:04", "two")
        for name, uploads, joined in (("numbers known", upload("10:00:01", 1, "one") + upload("10:00:02", 2, "two"), [True, False]), ("not known", "", [False, False])):
            with self.subTest(name):
                events, _account, _inventory = collect({"sync_log.log.1": uploads + requests, "sync_log.log": shared})
                *_uploads, first, second, done = events
                self.assertEqual(["completed_at" in event for event in (first, second)], joined)
                self.assertEqual(done.get("linked_line"), f"sync_log.log.1 {first['source_locator']}" if joined[0] else None)

    def test_a_deletion_without_a_file_number_takes_nothing_from_a_file_of_the_same_name(self) -> None:
        log = line("10:00:00", change("done", "UPLOAD", "CREATE", "name=report.docx, rid=D1, is_folder=False, modified=1714550000.5, size=2048"))
        log += line("10:00:01", change("done", "UPLOAD", "DELETE", "name=report.docx, rid=D2, is_folder=False"))
        (upload, deleted), _account, _inventory = collect({"sync_log.log": log})
        self.assertEqual((upload["size"], deleted["operation"], deleted["item_id"]), (2048, "delete", "D2"))
        self.assertFalse({"size", "file_modified_at", "event_note"} & set(deleted))

    def test_a_change_of_permissions_without_its_result_is_neither_shared_nor_unshared(self) -> None:
        log = line("10:00:00", change("done", "DOWNLOAD", "CHANGE_ACL", "ino=1, name=b.txt, rid=D9, is_folder=False"))
        [event], _account, _inventory = collect({"sync_log.log": log})
        self.assertEqual((event["operation"], event["timestamp_kind"], event["event_type_raw"]), ("permission-change", "event", "CHANGE_ACL"))
        self.assertIn("구분 기록 없음", event["operation_label"])
        self.assertNotIn("shared", event)

    def test_rotated_logs_are_read_oldest_first_and_an_unfinished_upload_is_marked(self) -> None:
        def upload(stage: str, number: int) -> str:
            return change(stage, "UPLOAD", "CREATE", f"ino={number}, path=u'{FOLDER}', name=u'{number}.txt', is_folder=False, size=1")

        events, account, _inventory = collect(
            {
                "sync_log.log": line("11:00:00", upload("done", 1)) + line("11:00:01", upload("start", 2)),
                "sync_log.log.1": line("10:00:00", "Initializing User instance with new credentials. kim@example.com")
                + line("10:59:59", upload("start", 1)),
            }
        )
        self.assertEqual([brief(event) for event in events], [("sign-in", "completed", ""), ("upload", "completed", "1.txt"), ("upload", "started", "2.txt")])
        self.assertEqual([event["account"] for event in events], ["kim@example.com"] * 3)
        self.assertEqual((events[2]["timestamp_kind"], events[2]["bulk_rule_eligible"]), ("transfer-started", False))
        self.assertTrue(str(account["source_path"]).endswith("sync_log.log.1"))

    def test_lines_that_cannot_be_read_are_counted_and_named(self) -> None:
        log = (
            "garbage before the first entry\n"
            + "2024-05-02 10:00:00,250 +0900 INFO Worker starting on [ without a process id\n"
            + line("10:00:01", "Worker successfully completed [SomethingElse(1)]")
            + line("10:00:02", change("done", "UPLOAD", "TELEPORT", f"ino=1, path=u'{FOLDER}', name=u'a.txt', is_folder=False"))
            + line("10:00:03", "Traceback") + "  File \"x\", line 1\n"
        )  # fmt: skip
        events, _account, inventory = collect({"sync_log.log": log})
        self.assertEqual(events, [])
        self.assertEqual(inventory["extra_counts"]["drive_log_lines_unparsed"], 4)
        self.assertEqual(inventory["extra_counts"]["drive_log_lines_continuation"], 1)
        self.assertIn("형식을 알 수 없는 줄·이벤트 4건", inventory["inventory_reason"])


class TimelineSummaryTests(unittest.TestCase):
    def test_summary_names_the_file_and_marks_a_search_index_copy(self) -> None:
        event = {"client_label": "Google Drive", "operation_label": "삭제", "item_path": "C:\\Users\\kim\\Google Drive\\a.txt"}
        self.assertEqual(
            build_artifact_summary("cloud-sync-event", "sync_log.log", event), "Google Drive 삭제: C:\\Users\\kim\\Google Drive\\a.txt"
        )
        mail = {"subject": "견적", "from": "이영희", "to": "김철수"}
        self.assertEqual(build_artifact_summary("email-message", "a.pst", mail), "메일 발송: 견적 · 이영희 → 김철수")
        copy = build_artifact_summary("email-message", "Windows.edb", {**mail, "recovery_method": "search-index"})
        self.assertTrue(copy.endswith("(Windows 검색 색인 사본)"))


if __name__ == "__main__":
    unittest.main()
