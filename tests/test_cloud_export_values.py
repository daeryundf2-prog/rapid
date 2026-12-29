"""Values of cloud export rows against the providers' documented field meanings.

Microsoft Graph: resources/message, resources/chatmessage, resources/recipient. Azure Monitor: activity-log-schema (REST
schema, and the storage/event hub schema whose ``identity`` holds "claims and authorization"). Office 365 Management
Activity API schema: CreationTime is UTC. 10:30 in Seoul (+09:00) is 01:30 UTC.
"""

from __future__ import annotations

import csv
import json
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.cloud.collection import CloudSkips, collect_cloud_json
from rapidtriage.artifacts.cloud.files import normalize_cloud_file
from rapidtriage.artifacts.cloud.provider import CloudExportProvider
from rapidtriage.artifacts.cloud.row_checks import cloud_file_risk_flags
from rapidtriage.artifacts.cloud_sync import classify_operation
from rapidtriage.artifacts.cloud_sync.provider import CloudSyncClientsProvider
from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events

UPN = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"
GRAPH_MAIL = {
    "id": "AAMk1",
    "createdDateTime": "2024-01-20T01:30:00Z",
    "receivedDateTime": "2024-01-15T01:30:05Z",
    "sentDateTime": "2024-01-15T01:30:00Z",
    "subject": "s",
    "from": {"emailAddress": {"name": "Kim", "address": "kim@c.com"}},
    "toRecipients": [
        {"emailAddress": {"name": "Lee", "address": "lee@c.com"}},
        {"emailAddress": {"name": "park@c.com", "address": "park@c.com"}},
    ],
    "body": {"contentType": "text", "content": "hello"},
    "internetMessageId": "<1@a>",
    "hasAttachments": True,
}


class CloudExportValueTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def rows(self) -> list[tuple[str, dict[str, object]]]:
        return [(row.artifact_type, row.details) for row in CloudExportProvider().collect(self.root)]

    def m365(self, name: str, payload: object) -> list[tuple[str, dict[str, object]]]:
        (self.root / "Export Summary 1.csv").write_text("a,b\n1,2\n", encoding="utf-8")
        path = self.root / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")
        return self.rows()

    def test_graph_mail_with_attachments_is_a_row(self) -> None:
        rows = self.m365("mail/m.json", {"value": [GRAPH_MAIL, {**GRAPH_MAIL, "hasAttachments": False}]})
        self.assertEqual([(kind, row["has_attachments"], row["attachment_count"]) for kind, row in rows], [("cloud-mail", True, ""), ("cloud-mail", False, "")])

    def test_a_broken_row_leaves_the_rows_around_it(self) -> None:
        path = self.root / "Export Summary 1.csv"
        path.write_text("a,b\n1,2\n", encoding="utf-8")
        with (self.root / "mail.csv").open("w", newline="", encoding="utf-8") as handle:
            csv.writer(handle).writerows([["Subject", "From", "To", "Date", "Attachments"], ["s", "a@a", "b@b", "2024-01-15T01:30:00Z", "a.pdf;b.pdf"], ["t", "a@a", "b@b", "2024-01-15T01:31:00Z", "2"]])
        self.assertEqual([row["attachment_count"] for kind, row in self.rows() if kind == "cloud-mail"], ["", "2"])

    def test_graph_mail_sender_time_and_identity(self) -> None:
        ((_, row),) = self.m365("mail/m.json", {"value": [GRAPH_MAIL]})
        self.assertEqual(
            (row["timestamp"], row["delivery_time"], row["from"], row["to"], row["message_id"], row["body_preview"]),
            ("2024-01-15T01:30:00+00:00", "2024-01-15T01:30:05+00:00", "Kim <kim@c.com>", "Lee <lee@c.com>, park@c.com", "<1@a>", "hello"),
        )
        self.assertEqual([event["timestamp_kind"] for event in iter_artifact_detail_events("cloud-mail", row)], ["sent"])

    def test_a_mail_without_a_sent_time_says_which_time_it_shows(self) -> None:
        mail = {key: value for key, value in GRAPH_MAIL.items() if key not in {"sentDateTime", "receivedDateTime"}}
        ((_, row),) = self.m365("mail/m.json", {"value": [mail]})
        self.assertEqual((row["timestamp"], row["timestamp_kind"]), ("2024-01-20T01:30:00+00:00", "mailbox-item-created"))

    def test_azure_actor_is_the_account_and_operation_what_was_done(self) -> None:
        base = {"time": "2019-01-21T22:14:26Z", "resourceId": "/subscriptions/s1", "operationName": "Microsoft.Support/write", "callerIpAddress": "111.111.111.11"}
        rest = {
            "caller": "rob@contoso.com",
            "eventName": {"value": "EndRequest", "localizedValue": "End request"},
            "operationName": {"value": "Microsoft.Network/networkSecurityGroups/write", "localizedValue": "Create"},
            "eventTimestamp": "2018-01-29T20:42:31Z",
            "resourceId": "/subscriptions/s1",
            "httpRequest": {"clientIpAddress": "111.111.111.12"},
        }
        cases = {
            "storage": ({**base, "identity": {"claims": {UPN: "admin@contoso.com", "name": "John Smith"}}}, "admin@contoso.com", "Microsoft.Support/write", "111.111.111.11"),
            "sign-in": ({**base, "identity": "Kim Minsu", "properties": {"userPrincipalName": "kim@c.com"}}, "kim@c.com", "Microsoft.Support/write", "111.111.111.11"),
            "sign-in-name-only": ({**base, "identity": "Kim Minsu"}, "Kim Minsu", "Microsoft.Support/write", "111.111.111.11"),
            "no-account": (base, "", "Microsoft.Support/write", "111.111.111.11"),
            "rest": (rest, "rob@contoso.com", "Microsoft.Network/networkSecurityGroups/write", "111.111.111.12"),
        }
        for name, (record, actor, operation, address) in cases.items():
            with self.subTest(name):
                (self.root / "a.json").write_text(json.dumps([record]), encoding="utf-8")
                ((_, row),) = self.rows()
                self.assertEqual((row["actor"], row["operation"], row["ip_address"]), (actor, operation, address))

    def test_unified_audit_time_is_utc_and_its_actor_the_user(self) -> None:
        record = {"CreationTime": "2024-01-15T01:30:00", "Operation": "FileDownloaded", "UserId": "kim@c.com", "Workload": "OneDrive", "RecordType": 6, "Actor": [{"ID": "10037FFE", "Type": 3}]}
        (self.root / "a.json").write_text(json.dumps([record]), encoding="utf-8")
        ((_, row),) = self.rows()
        self.assertEqual((row["timestamp"], row["actor"], "timestamp_timezone" in row), ("2024-01-15T01:30:00+00:00", "kim@c.com", False))

    def test_a_file_that_is_not_deleted(self) -> None:
        (self.root / "Export Summary 1.csv").write_text("a,b\n1,2\n", encoding="utf-8")
        cells = {"1": "False", "2": "True", "3": "2024-01-15T01:30:00Z", "4": "", "5": "0"}
        with (self.root / "onedrive files.csv").open("w", newline="", encoding="utf-8") as handle:
            csv.writer(handle).writerows([["id", "name", "webUrl", "lastModifiedDateTime", "deleted"], *([key, f"{key}.docx", "https://x/a", "2024-01-15 10:30:00", cell] for key, cell in cells.items())])
        rows = {row["file_id"]: row for kind, row in self.rows() if kind == "cloud-file"}
        self.assertEqual(
            {key: (row["deleted_status"], row["deleted_at"]) for key, row in rows.items()},
            {
                "1": ("not-observed", ""),
                "2": ("deleted-hint-present", ""),
                "3": ("deleted-hint-present", "2024-01-15T01:30:00+00:00"),
                "4": ("not-observed", ""),
                "5": ("not-observed", ""),
            },
        )
        self.assertEqual((rows["1"]["timestamp"], rows["1"]["timestamp_timezone"]), ("2024-01-15T10:30:00", "local-unknown"))

    def test_a_teams_message_is_edited_only_when_it_was(self) -> None:
        message = {"id": "1", "chatId": "19:x", "createdDateTime": "2024-01-15T01:30:00Z", "body": {"contentType": "text", "content": "hi"}}
        cases = [
            ({"lastModifiedDateTime": "2024-01-15T01:30:00.000Z"}, "not-observed"),
            ({"lastModifiedDateTime": "2024-01-15T02:00:00Z", "lastEditedDateTime": None}, "not-observed"),
            ({"lastModifiedDateTime": "2024-01-15T02:00:00Z", "lastEditedDateTime": "2024-01-15T02:00:00Z"}, "edited-hint-present"),
        ]
        rows = self.m365("teams/m.json", {"value": [{**message, **fields} for fields, _ in cases]})
        self.assertEqual([row["teams_message_review_profile"]["edited_status"] for _, row in rows], [expected for _, expected in cases])  # type: ignore[index]

    def test_takeout_zip_mail_time_reaches_the_timeline(self) -> None:
        mails = [("Mon, 15 Jan 2024 10:30:00 +0900", "2024-01-15T01:30:00+00:00", "UTC"), ("Mon, 15 Jan 2024 10:30:00", "2024-01-15T10:30:00", "local-unknown")]
        mbox = "".join(f"From x Mon Jan 15 01:30:00 2024\r\nFrom: a@a.com\r\nBcc: c@c.com\r\nDate: {date}\r\nSubject: s\r\n\r\nx\r\n\r\n" for date, _, _ in mails)
        with zipfile.ZipFile(self.root / "takeout-20240115T000000Z-001.zip", "w") as archive:
            archive.writestr("Takeout/archive_browser.html", "<html/>")
            archive.writestr("Takeout/Mail/All mail.mbox", mbox)
        rows = [row for kind, row in self.rows() if kind == "cloud-mail"]
        self.assertEqual([(row["timestamp"], row.get("timestamp_timezone", "UTC"), row["timestamp_raw"], row["bcc"]) for row in rows], [(time, zone, date, "c@c.com") for date, time, zone in mails])
        self.assertEqual([len(list(iter_artifact_detail_events("cloud-mail", row))) for row in rows], [1, 1])

    def test_the_owners_of_a_drive_file_are_names(self) -> None:
        """Google Drive API, files resource: ``owners[]`` is a list of users with ``emailAddress`` and ``displayName``."""
        owners = [{"displayName": "Kim", "email": "kim@c.com"}, {"displayName": "Lee"}]
        self.assertEqual(normalize_cloud_file({"id": "1", "name": "a", "owners": owners}, source_path="takeout/drive/a.json")["owner"], "kim@c.com, Lee")

    def test_a_sync_event_time_without_a_zone(self) -> None:
        store = self.root / "Users/kim/AppData/Local/Dropbox/instance1"
        store.mkdir(parents=True)
        with sqlite3.connect(store / "sync_history.db") as connection:
            connection.execute("CREATE TABLE sync_history (file_event_type, direction, local_path, timestamp)")
            connection.executemany("INSERT INTO sync_history VALUES ('delete', 'local', 'C:\\a', ?)", [("2024-01-15 10:30:00",), (1705282200,)])
        connection.close()
        rows = [row.details for row in CloudSyncClientsProvider().collect(self.root) if row.artifact_type == "cloud-sync-event"]
        self.assertEqual([(row["timestamp"], row.get("timestamp_timezone")) for row in rows], [("2024-01-15T10:30:00", "local-unknown"), ("2024-01-15T01:30:00+00:00", None)])

    def test_location_accuracy_zero_is_a_value(self) -> None:
        (self.root / "archive_browser.html").write_text("<html/>", encoding="utf-8")
        (self.root / "Records.json").write_text(json.dumps({"locations": [{"latitudeE7": 1, "longitudeE7": 1, "accuracy": 0, "timestamp": "2024-01-15T01:30:00Z"}]}), encoding="utf-8")
        ((_, row),) = self.rows()
        self.assertEqual(row["accuracy_meters"], "0")

    def test_a_takeout_photo_sidecar_is_a_row_the_photo_rules_read(self) -> None:
        """Google Takeout Photos: ``<photo>.json`` holds title, photoTakenTime, creationTime, geoData and geoDataExif."""
        (self.root / "archive_browser.html").write_text("<html/>", encoding="utf-8")
        folder = self.root / "Google Photos" / "Photos from 2020"
        folder.mkdir(parents=True)
        sidecar = {"title": "IMG_0001.jpg", "description": "", "imageViews": "3",
                   "creationTime": {"timestamp": "1714554000"}, "photoTakenTime": {"timestamp": "1577869200"},
                   "geoData": {"latitude": 37.5, "longitude": 127.0}, "geoDataExif": {"latitude": 35.1, "longitude": 129.0},
                   "url": "https://photos.google.com/photo/AF1Qip"}
        (folder / "IMG_0001.jpg.json").write_text(json.dumps(sidecar), encoding="utf-8")
        ((kind, row),) = self.rows()
        self.assertEqual((kind, row["file_name"], row["raw"]["photoTakenTime"]), ("cloud-file", "IMG_0001.jpg", {"timestamp": "1577869200"}))

    def test_user_files_stored_in_takeout_drive_are_not_provider_rows(self) -> None:
        """Google Takeout ``Drive/`` holds the account's own stored files, not export metadata."""
        drive = self.root / "Takeout" / "Drive"
        drive.mkdir(parents=True)
        (self.root / "Takeout" / "archive_browser.html").write_text("<html/>", encoding="utf-8")
        (drive / "products.csv").write_text("id,name,size,price\n1,Widget,3,9.99\n2,Gadget,4,5.00\n", encoding="utf-8")
        with zipfile.ZipFile(drive / "backup.zip", "w") as archive:
            archive.writestr("mail.json", json.dumps([{"subject": "s", "from": "a@a.com", "to": "b@b.com"}]))
        self.assertEqual(self.rows(), [])

    def test_a_large_json_outside_an_export_root_is_judged_by_its_head(self) -> None:
        path = self.root / "app" / "dump.json"
        path.parent.mkdir()
        path.write_text(json.dumps([{"key": "v" * 100}] * 2000), encoding="utf-8")
        with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("the whole file was read")):
            self.assertEqual(list(collect_cloud_json(path, skips=CloudSkips(), walk_root=self.root)), [])

    def test_a_negative_e7_coordinate_written_unsigned_is_negative(self) -> None:
        """Takeout Records.json writes some negative E7 values as unsigned 32-bit integers."""
        (self.root / "archive_browser.html").write_text("<html/>", encoding="utf-8")
        location = {"latitudeE7": 4252147296, "longitudeE7": 1271234567, "timestamp": "2024-01-15T01:30:00Z"}
        (self.root / "Records.json").write_text(json.dumps({"locations": [location]}), encoding="utf-8")
        ((_, row),) = self.rows()
        self.assertEqual((row["latitude"], row["longitude"]), (-4.282, 127.1234567))

    def test_an_archive_or_document_name_is_reviewable_with_or_without_a_url(self) -> None:
        cases = [("case.zip", ""), ("notes", "https://contoso.sharepoint.com/sites/s/case.pdf?web=1"), ("case.zip", "https://drive.google.com/file/d/1/view?usp=drivesdk")]
        self.assertEqual(["reviewable-document-or-archive" in cloud_file_risk_flags(name, url) for name, url in cases], [True, True, True])
        self.assertNotIn("reviewable-document-or-archive", cloud_file_risk_flags("notes.txt", "https://drive.google.com/file/d/1/view"))

    def test_an_unshare_is_not_a_share(self) -> None:
        """OneDrive log function UnshareItem and a Dropbox sync_history ``unshare`` event revoke sharing."""
        self.assertEqual([classify_operation(name) for name in ("UnshareItem", "OnSharingStateChanged")], ["unshare", "share"])
        store = self.root / "Users/kim/AppData/Local/Dropbox/instance1"
        store.mkdir(parents=True)
        with sqlite3.connect(store / "sync_history.db") as connection:
            connection.execute("CREATE TABLE sync_history (file_event_type, direction, local_path, timestamp)")
            connection.executemany("INSERT INTO sync_history VALUES (?, 'local', 'C:\\a', 1705282200)", [("unshare",), ("share",)])
        connection.close()
        rows = [row.details for row in CloudSyncClientsProvider().collect(self.root) if row.artifact_type == "cloud-sync-event"]
        self.assertEqual([(row["operation"], row["timestamp_kind"]) for row in rows], [("unshare", "cloud-unshare"), ("share", "cloud-share")])


if __name__ == "__main__":
    unittest.main()
