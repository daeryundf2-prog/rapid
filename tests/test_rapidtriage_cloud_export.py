from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.cloud import (
    CloudExportProvider,
    normalize_cloud_audit,
    values,
)
from rapidtriage.artifacts.cloud.collection import CloudSkips, collect_cloud_json
from rapidtriage.artifacts.cloud.records import build_record
from rapidtriage.artifacts.cloud.scope import CloudExportScope
from rapidtriage.artifacts.cloud.values import CsvExportRows
from rapidtriage.cli import build_parser, main


class RapidTriageCloudExportTests(unittest.TestCase):
    def test_parser_exposes_cloud_export_collector_kind(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices
        help_text = commands["artifacts"].format_help()

        self.assertIn("cloud-export", help_text)

    def test_cloud_export_collects_iaas_audit_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            cloudtrail = root / "AWS" / "CloudTrail" / "cloudtrail.json"
            cloudtrail.parent.mkdir(parents=True)
            cloudtrail.write_text(
                json.dumps(
                    {
                        "Records": [
                            {
                                "eventTime": "2026-05-01T01:02:03Z",
                                "eventSource": "iam.amazonaws.com",
                                "eventName": "CreateAccessKey",
                                "awsRegion": "us-east-1",
                                "sourceIPAddress": "198.51.100.10",
                                "recipientAccountId": "123456789012",
                                "userIdentity": {"arn": "arn:aws:iam::123456789012:user/alice"},
                                "requestParameters": {"userName": "alice"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            output = root / "iaas-cloud-artifacts.json"

            exit_code = main(["artifacts", str(root), "--kind", "cloud-export", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["summary"]["artifact_count"], 1)
            artifact = payload["artifacts"][0]
            self.assertEqual(artifact["artifact_type"], "cloud-iaas-audit")
            details = artifact["details"]
            self.assertEqual(details["service"], "aws-cloudtrail")
            self.assertEqual(details["operation"], "CreateAccessKey")
            self.assertEqual(details["principal"], "arn:aws:iam::123456789012:user/alice")
            self.assertEqual(details["ip_address"], "198.51.100.10")
            self.assertIn("identity-privilege-action", details["risk_flags"])
            self.assertEqual(details["cloud_family"], "iaas-cloud")

    def test_every_cloud_row_says_that_deletion_and_completeness_were_not_checked(self) -> None:
        for artifact_type in ("mail", "file", "message", "audit", "location", "activity", "iaas-audit"):
            with self.subTest(artifact_type=artifact_type):
                row = build_record(
                    Path("export.json"), artifact_type=f"cloud-{artifact_type}", source_index=0, source_hashes={},
                    details={"service": "aws-cloudtrail" if artifact_type == "iaas-audit" else "microsoft-365"},
                )
                self.assertIn("completeness of the provider's export were not checked", row.details["legal_limitations"][0])

    def test_takeout_zero_coordinates_are_distinct_from_missing_coordinates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            takeout = root / "Takeout"
            history = takeout / "Location History"
            history.mkdir(parents=True)
            (takeout / "archive_browser.html").write_text("<html>Takeout</html>", encoding="utf-8")
            locations = [
                {"latitudeE7": 0, "longitudeE7": 12000000},
                {"latitudeE7": -34000000, "longitudeE7": 0},
                {"latitudeE7": 0},
            ]
            (history / "Records.json").write_text(json.dumps({"locations": locations}), encoding="utf-8")
            rows = [
                row.details for row in CloudExportProvider().collect(root)
                if row.artifact_type == "cloud-location"
            ]
        self.assertEqual(
            [(row["latitude"], row["longitude"], "precise-location" in row["risk_flags"]) for row in rows],
            [(0.0, 1.2, True), (-3.4, 0.0, True), (0.0, None, False)],
        )

    def test_out_of_range_epoch_keeps_the_raw_value_and_later_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            takeout = root / "Takeout"
            history = takeout / "Location History"
            history.mkdir(parents=True)
            (takeout / "archive_browser.html").write_text("<html>Takeout</html>", encoding="utf-8")
            locations = [
                {"latitudeE7": 375000000, "longitudeE7": 1270000000, "timestampMs": "17384076001230010000"},
                {"latitudeE7": 375000000, "longitudeE7": 1270000000, "timestampMs": "1738407600123"},
            ]
            (history / "Records.json").write_text(json.dumps({"locations": locations}), encoding="utf-8")
            timestamps = [
                row.details["timestamp"] for row in CloudExportProvider().collect(root)
                if row.artifact_type == "cloud-location"
            ]
        self.assertEqual(timestamps, ["17384076001230010000", "2025-02-01T11:00:00.123000+00:00"])

    def test_cloud_export_inventories_provider_zip_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            archive_path = root / "takeout-archive.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                # Export-root signature: every Takeout archive carries archive_browser.html.
                archive.writestr("Takeout/archive_browser.html", "<html>Takeout</html>")
                archive.writestr(
                    "Takeout/Mail/messages.json",
                    json.dumps(
                        [
                            {
                                "subject": "Exported message",
                                "from": "alice@example.com",
                                "date": "2026-05-01T00:00:00Z",
                                "messageId": "msg-1",
                            }
                        ]
                    ),
                )
                archive.writestr(
                    "Takeout/Mail/All mail Including Spam and Trash.mbox",
                    "\n".join(
                        [
                            "From alice@example.com Fri May 01 00:00:00 2026",
                            "Message-ID: <gmail-mbox-1@example.com>",
                            "Date: Fri, 01 May 2026 00:30:00 +0000",
                            "From: Alice <alice@example.com>",
                            "To: Bob <bob@example.com>",
                            "Subject: Invoice password from MBOX",
                            "",
                            "Please review the invoice password from archived mail.",
                            "",
                            "From bob@example.com Fri May 01 00:45:00 2026",
                            "Message-ID: <gmail-mbox-2@example.com>",
                            "In-Reply-To: <gmail-mbox-1@example.com>",
                            "References: <gmail-mbox-1@example.com>",
                            "Date: Fri, 01 May 2026 00:45:00 +0000",
                            "From: Bob <bob@example.com>",
                            "To: Alice <alice@example.com>",
                            "Subject: Re: Invoice password from MBOX",
                            "",
                            "Confirmed the invoice password thread.",
                            "",
                        ]
                    ),
                )
                archive.writestr(
                    "Takeout/Drive/My Drive/file-metadata.json",
                    json.dumps([{"name": "case.pdf", "id": "drive-1", "modifiedTime": "2026-05-01T01:00:00Z"}]),
                )
                archive.writestr(
                    "Takeout/Location History/Records.json",
                    json.dumps({"locations": [{"timestamp": "2026-05-01T02:00:00Z", "latitudeE7": 374220000}]}),
                )
                archive.writestr(
                    "M365/Audit/UnifiedAuditLog.csv",
                    "\n".join(
                        [
                            "CreationTime,Operation,UserId,ClientIP,ObjectId",
                            "2026-05-01T03:00:00Z,FileDeleted,alice@example.com,198.51.100.7,/sites/case/doc.docx",
                        ]
                    ),
                )
            output = root / "cloud-archive-artifacts.json"

            exit_code = main(["artifacts", str(root), "--kind", "cloud-export", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["summary"]["artifact_count"], 7)
            artifact = next(item for item in payload["artifacts"] if item["artifact_type"] == "cloud-export-archive")
            self.assertEqual(artifact["artifact_type"], "cloud-export-archive")
            details = artifact["details"]
            self.assertEqual(details["source_format"], "zip")
            self.assertEqual(details["service"], "google-takeout")
            self.assertEqual(details["cloud_family"], "google")
            self.assertEqual(details["archive_entry_count"], 6)
            self.assertEqual(details["archive_json_entry_count"], 3)
            self.assertEqual(details["archive_csv_entry_count"], 1)
            self.assertTrue(details["validation_checks"]["archive_opened"])
            self.assertTrue(details["validation_checks"]["archive_entry_manifest_emitted"])
            self.assertTrue(details["validation_checks"]["original_export_hash_verified"])
            manifest = details["cloud_archive_manifest"]
            self.assertEqual(manifest["manifest_version"], "cloud-export-archive-manifest-v1")
            self.assertEqual(manifest["source_sha256"], details["source_hashes"]["sha256"])
            self.assertEqual(manifest["json_entry_count"], 3)
            self.assertEqual(manifest["product_counts"]["gmail"], 2)
            self.assertEqual(manifest["csv_entry_count"], 1)
            self.assertEqual(manifest["product_counts"]["drive"], 1)
            self.assertEqual(manifest["product_counts"]["location-history"], 1)
            self.assertEqual(len(manifest["manifest_sha256"]), 64)
            self.assertEqual(details["cloud_archive_manifest_hash"], manifest["manifest_sha256"])
            self.assertIn("provider-export-archive", details["risk_flags"])
            self.assertIn("contains-mail-export", details["risk_flags"])
            self.assertIn("contains-location-export", details["risk_flags"])
            archive_mail = next(
                item
                for item in payload["artifacts"]
                if item["artifact_type"] == "cloud-mail"
                and item["details"].get("source_format") == "zip-mbox-entry"
                and item["details"].get("message_id") == "<gmail-mbox-1@example.com>"
            )
            mail_details = archive_mail["details"]
            self.assertEqual(mail_details["source_format"], "zip-mbox-entry")
            self.assertEqual(mail_details["service"], "gmail-takeout")
            self.assertEqual(mail_details["subject"], "Invoice password from MBOX")
            self.assertEqual(mail_details["message_id"], "<gmail-mbox-1@example.com>")
            self.assertEqual(mail_details["thread_root_id"], "<gmail-mbox-1@example.com>")
            self.assertEqual(mail_details["normalized_thread_subject"], "Invoice password from MBOX")
            self.assertEqual(mail_details["gmail_thread_profile"]["profile_version"], "gmail-takeout-thread-profile-v1")
            self.assertEqual(mail_details["gmail_thread_profile"]["thread_link_status"], "single-message-or-root")
            self.assertEqual(mail_details["archive_entry_index"], 4)
            self.assertEqual(mail_details["archive_message_index"], 0)
            self.assertIn("provider-archive-embedded-mail", mail_details["risk_flags"])
            self.assertTrue(mail_details["validation_checks"]["archive_embedded_row"])
            self.assertTrue(mail_details["validation_checks"]["bounded_archive_entry_parse"])
            self.assertTrue(mail_details["validation_checks"]["gmail_thread_profile_emitted"])
            self.assertIn("archive_entry_name", mail_details["google_takeout_parser_manifest"]["row_citation"]["row_pivots"])
            self.assertIn("thread_root_id", mail_details["google_takeout_parser_manifest"]["row_citation"]["row_pivots"])
            archive_reply_mail = next(
                item
                for item in payload["artifacts"]
                if item["artifact_type"] == "cloud-mail"
                and item["details"].get("source_format") == "zip-mbox-entry"
                and item["details"].get("message_id") == "<gmail-mbox-2@example.com>"
            )
            reply_details = archive_reply_mail["details"]
            self.assertEqual(reply_details["archive_message_index"], 1)
            self.assertEqual(reply_details["thread_root_id"], "<gmail-mbox-1@example.com>")
            self.assertEqual(reply_details["thread_parent_id"], "<gmail-mbox-1@example.com>")
            self.assertEqual(reply_details["normalized_thread_subject"], "Invoice password from MBOX")
            self.assertEqual(reply_details["gmail_thread_profile"]["thread_link_status"], "reply-linked")
            self.assertEqual(reply_details["google_takeout_review_profile"]["product_family"], "gmail")
            self.assertIn("thread_root_id", reply_details["google_takeout_review_profile"]["present_primary_pivots"])
            archive_json_mail = next(
                item
                for item in payload["artifacts"]
                if item["artifact_type"] == "cloud-mail"
                and item["details"].get("source_format") == "zip-json-entry"
            )
            json_mail_details = archive_json_mail["details"]
            self.assertEqual(json_mail_details["subject"], "Exported message")
            self.assertEqual(json_mail_details["archive_entry_name"], "Takeout/Mail/messages.json")
            self.assertEqual(json_mail_details["archive_json_row_index"], 0)
            self.assertIn("provider-archive-embedded-json", json_mail_details["risk_flags"])
            self.assertTrue(json_mail_details["validation_checks"]["archive_json_row_index_present"])
            archive_file = next(item for item in payload["artifacts"] if item["artifact_type"] == "cloud-file")
            self.assertEqual(archive_file["details"]["source_format"], "zip-json-entry")
            self.assertEqual(archive_file["details"]["file_name"], "case.pdf")
            self.assertEqual(archive_file["details"]["archive_entry_name"], "Takeout/Drive/My Drive/file-metadata.json")
            archive_location = next(item for item in payload["artifacts"] if item["artifact_type"] == "cloud-location")
            self.assertEqual(archive_location["details"]["source_format"], "zip-json-entry")
            self.assertEqual(archive_location["details"]["latitude"], 37.422)
            self.assertEqual(archive_location["details"]["archive_entry_name"], "Takeout/Location History/Records.json")
            archive_audit = next(item for item in payload["artifacts"] if item["artifact_type"] == "cloud-audit")
            audit_details = archive_audit["details"]
            self.assertEqual(audit_details["source_format"], "zip-csv-entry")
            self.assertEqual(audit_details["service"], "microsoft-365")
            self.assertEqual(audit_details["operation"], "FileDeleted")
            self.assertEqual(audit_details["archive_entry_name"], "M365/Audit/UnifiedAuditLog.csv")
            self.assertEqual(audit_details["archive_csv_row_index"], 0)
            self.assertTrue(audit_details["validation_checks"]["archive_csv_row_index_present"])
            self.assertIn("archive_csv_row_index", audit_details["m365_export_parser_manifest"]["row_citation"]["row_pivots"])

    def test_cloud_export_parses_ai_service_zip_export_conversations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            archive_path = root / "ChatGPT-export.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr(
                    "conversations.json",
                    json.dumps(
                        [
                            {
                                "title": "Incident notes",
                                "mapping": {
                                    "question": {
                                        "message": {
                                            "author": {"role": "user"},
                                            "content": {"parts": ["find evtx"]},
                                        }
                                    },
                                    "answer": {
                                        "message": {
                                            "author": {"role": "assistant"},
                                            "content": {"parts": ["check 4624"]},
                                        }
                                    },
                                },
                            }
                        ],
                        ensure_ascii=False,
                    ),
                )
            output = root / "cloud-ai-archive-artifacts.json"

            exit_code = main(["artifacts", str(root), "--kind", "cloud-export", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            ai = next(
                item for item in payload["artifacts"] if item["artifact_type"] == "ai-service-export-conversation"
            )
            self.assertEqual(ai["provider"], "cloud-export-artifacts")
            details = ai["details"]
            self.assertEqual(details["source_format"], "zip-json-entry")
            self.assertEqual(details["coverage_status"], "service-export-zip-json-candidate")
            self.assertEqual(details["archive_entry_name"], "conversations.json")
            self.assertEqual(details["ai_service_counts"][0]["value"], "ChatGPT")
            self.assertEqual(details["complete_pair_count"], 1)
            self.assertEqual(details["conversation_candidates"][0]["source_storage_kind"], "service-export-zip-json")
            self.assertIn("::conversations.json", details["conversation_candidates"][0]["source_path"])
            self.assertIn("archive completeness", details["validation_guidance"].lower())
            archive = next(item for item in payload["artifacts"] if item["artifact_type"] == "cloud-export-archive")
            self.assertEqual(archive["details"]["archive_entry_count"], 1)

    def test_cloud_export_collects_standalone_csv_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            csv_path = root / "m365-audit.csv"
            csv_path.write_text(
                "\n".join(
                    [
                        "CreationTime,Operation,UserId,ClientIP,ObjectId",
                        "2026-05-01T03:00:00Z,FileAccessed,bob@example.com,198.51.100.8,/sites/case/readme.txt",
                    ]
                ),
                encoding="utf-8",
            )
            output = root / "cloud-csv-artifacts.json"

            exit_code = main(["artifacts", str(root), "--kind", "cloud-export", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["summary"]["artifact_count"], 1)
            artifact = payload["artifacts"][0]
            self.assertEqual(artifact["artifact_type"], "cloud-audit")
            details = artifact["details"]
            self.assertEqual(details["source_format"], "csv")
            self.assertEqual(details["operation"], "FileAccessed")
            self.assertEqual(details["actor"], "bob@example.com")
            self.assertEqual(details["csv_row_index"], 0)
            self.assertIn("provider-csv-row", details["risk_flags"])
            self.assertTrue(details["validation_checks"]["bounded_csv_row_parse"])

    def test_csv_cells_beyond_the_header_stay_in_the_raw_row(self) -> None:
        """RFC 4180 expects equal field counts; a longer row is damaged evidence, and its cells are shown."""
        data = "CreationTime,Operation,UserId,ClientIP,ObjectId\n2026-05-01T03:00:00Z,FileAccessed,bob@example.com,198.51.100.8,/a.txt,extra,more\n"
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "m365-audit.csv").write_text(data, encoding="utf-8")
            with zipfile.ZipFile(root / "m365-export.zip", "w") as archive:
                archive.writestr("Takeout/archive_browser.html", "<html></html>")
                archive.writestr("M365/Audit/UnifiedAuditLog.csv", data)
            rows = [record.details for record in CloudExportProvider().collect(root) if record.artifact_type == "cloud-audit"]
        self.assertEqual(sorted(row["source_format"] for row in rows), ["csv", "zip-csv-entry"])
        for row in rows:
            self.assertEqual((row["actor"], row["raw"]["csv_extra_fields"]), ("bob@example.com", ["extra", "more"]))

    def test_csv_that_breaks_half_way_names_the_error_and_keeps_the_rows_before_it(self) -> None:
        previous = csv.field_size_limit(1_000)
        self.addCleanup(csv.field_size_limit, previous)
        head = b"Operation,UserId\nFileAccessed,bob\n"
        for tail, line_limit, reason in ((b"x" * 1_001 + b",eve\n", 8_000, "field larger than field limit"), (b"x,eve," * 500 + b"\n", 100, "line longer than 100 characters")):
            with self.subTest(reason=reason), patch.object(values, "CSV_LINE_MAX_CHARS", line_limit):
                rows = CsvExportRows(lambda data=head + tail: io.BytesIO(data), limit=10)
                self.assertEqual(list(rows), [{"Operation": "FileAccessed", "UserId": "bob"}])
                self.assertEqual((rows.read, rows.total), (1, 1))
                self.assertIn(reason, rows.error)

    def test_broken_csv_is_reported_beside_the_rows_before_the_break(self) -> None:
        """A cell over the csv module's limit ends the reading; the report cites the file or the ZIP member."""
        previous = csv.field_size_limit(1_000)
        self.addCleanup(csv.field_size_limit, previous)
        head = "CreationDate,UserIds,Operations,AuditData\n"
        row = "2026-05-01T03:00:00Z,analyst@example.test,FileDeleted,{}\n"
        long = "x" * 2_000 + "\n"
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "audit.csv").write_text(head + row + long + row, encoding="utf-8")
            takeout = root / "Takeout"
            takeout.mkdir()
            (takeout / "archive_browser.html").write_text("<html>Takeout</html>", encoding="utf-8")
            (takeout / "lost.csv").write_text(head + long, encoding="utf-8")
            with zipfile.ZipFile(root / "takeout-archive.zip", "w") as archive:
                archive.writestr("Takeout/archive_browser.html", "<html>Takeout</html>")
                archive.writestr("Takeout/Mail/cut.csv", "subject,from,date\nhello,a@example.test,2026-05-01T00:00:00Z\n" + long)
            records = list(CloudExportProvider().collect(root))
        reports = {(Path(r.path).name, r.details.get("archive_entry_name")): r.details for r in records if r.artifact_type == "collection-error"}
        self.assertEqual({key: details["rows_read"] for key, details in reports.items()},
                         {("audit.csv", None): 1, ("lost.csv", None): 0, ("takeout-archive.zip", "Takeout/Mail/cut.csv"): 1})
        for key, details in reports.items():
            with self.subTest(key):
                self.assertIn("field larger than field limit", details["reason_ko"])
                self.assertTrue(details["parser_error"] and details["source_hashes"]["sha256"] and details["cloud_export_root_signature"])
        self.assertEqual(sorted(r.artifact_type for r in records if r.artifact_type in ("cloud-audit", "cloud-mail")), ["cloud-audit", "cloud-mail"])

    def test_cut_json_keeps_the_whole_records_and_is_reported(self) -> None:
        """At every length only whole records become rows; a cut file inside an export root is always reported."""
        mail = [{"subject": f"mail {n}", "from": "a@example.test", "to": ["b@example.test"], "date": "2026-05-01T00:00:00Z", "messageId": str(n)} for n in (1, 2, 3)]
        locations = [{"timestampMs": "1738407600123", "latitudeE7": 375665350, "longitudeE7": n} for n in (1, 2)]
        account = {"email": "alice@example.com", "name": "Alice", "files": None}
        for name, payload, kind, total in (("list", mail, "cloud-mail", 3), ("object", {"next": "x", "messages": mail}, "cloud-mail", 3),
                                           ("locations", {"locations": locations}, "cloud-location", 2), ("single", account, "cloud-account", 0)):
            text = json.dumps(payload).encode()
            most = 0
            with tempfile.TemporaryDirectory() as tmp_dir:
                path = Path(tmp_dir) / "data.json"
                scope = CloudExportScope(Path(tmp_dir), "google", "google-takeout", "test")
                path.write_bytes(text)
                complete = list(collect_cloud_json(path, scope=scope, skips=CloudSkips()))
                whole = [r.details["raw"] for r in complete]
                self.assertEqual({r.artifact_type for r in complete}, {kind})
                for length in (*range(1, len(text), 3), len(text) - 1):
                    path.write_bytes(text[:length])
                    *rows, report = collect_cloud_json(path, scope=scope, skips=CloudSkips())
                    self.assertEqual((report.artifact_type, report.details["rows_read"]), ("collection-error", len(rows)), (name, length))
                    self.assertEqual([r.details["raw"] for r in rows], whole[: len(rows)], (name, length))
                    most = max(most, len(rows))
            self.assertEqual(most, total, name)

    def test_damaged_json_in_and_beside_an_archive(self) -> None:
        """Invalid bytes, a broken document, a byte order mark, a ZIP member with a wrong CRC and an unrelated file."""
        row = b'{"subject": "hello", "from": "a@example.test", "date": "2026-05-01T00:00:00Z", "messageId": "1"}'
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "loose.json").write_bytes(b"[" + row + b", {")
            mail = root / "Takeout" / "Mail"
            mail.mkdir(parents=True)
            (root / "Takeout" / "archive_browser.html").write_text("<html>Takeout</html>", encoding="utf-8")
            (mail / "bom.json").write_bytes(b"\xef\xbb\xbf[" + row + b"]")
            (mail / "bytes.json").write_bytes(b"[" + row.replace(b"hello", b"h\xff") + b"]")
            (mail / "zero.json").write_bytes(bytes(100))
            with zipfile.ZipFile(root / "takeout-archive.zip", "w") as archive:
                archive.writestr("Takeout/archive_browser.html", "<html>Takeout</html>")
                archive.writestr("Takeout/Mail/crc.json", b"[" + row.replace(b"hello", b"CRCBAD") + b"]")
                archive.writestr("Takeout/Mail/cut.json", b"[" + row + b", " + row[:-9])
            data = (root / "takeout-archive.zip").read_bytes()
            (root / "takeout-archive.zip").write_bytes(data.replace(b"CRCBAD", b"CRCBED"))
            records = list(CloudExportProvider().collect(root))
        errors = [r.details for r in records if r.artifact_type == "collection-error"]
        self.assertTrue(all(details["parser_error"] and details["source_hashes"]["sha256"] for details in errors))
        reports = sorted((Path(details["source_path"]).name, details.get("archive_entry_name", ""), details.get("rows_read")) for details in errors)
        self.assertEqual(reports, [("bytes.json", "", None), ("takeout-archive.zip", "Takeout/Mail/crc.json", None),
                                   ("takeout-archive.zip", "Takeout/Mail/cut.json", 1), ("zero.json", "", 0)])
        self.assertEqual(sorted(Path(r.path).name for r in records if r.artifact_type == "cloud-mail"), ["bom.json", "bytes.json", "takeout-archive.zip"])

    def test_unreadable_csv_of_an_export_is_reported_and_the_next_file_is_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            takeout = Path(tmp_dir) / "Takeout"
            (takeout / "Mail").mkdir(parents=True)
            (takeout / "archive_browser.html").write_text("<html>Takeout</html>", encoding="utf-8")
            for name in ("a.csv", "b.csv"):
                (takeout / "Mail" / name).write_text("subject,from,date\nhello,a@example.test,2026-05-01T00:00:00Z\n", encoding="utf-8")
            read = Path.open

            def refuse(path: Path, *args, **kwargs):
                if path.name == "a.csv":
                    raise PermissionError(13, "Permission denied")
                return read(path, *args, **kwargs)

            with patch.object(Path, "open", refuse):
                records = list(CloudExportProvider().collect(Path(tmp_dir)))
        self.assertEqual([(Path(r.path).name, r.artifact_type) for r in records], [("a.csv", "collection-error"), ("b.csv", "cloud-mail")])
        self.assertEqual((records[0].details["reason"], records[0].details["error"]), ("unreadable", "Permission denied"))

    def test_m365_unified_audit_csv_preserves_actor_operation_and_time_in_citation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "audit.csv").write_text(
                "CreationDate,UserIds,Operations,AuditData\n"
                "2026-05-01T03:00:00Z,analyst@example.test,FileDeleted,{}\n",
                encoding="utf-8",
            )
            (record,) = CloudExportProvider().collect(root)

        self.assertEqual(record.artifact_type, "cloud-audit")
        details = record.details
        expected = {
            "actor": "analyst@example.test",
            "operation": "FileDeleted",
            "timestamp": "2026-05-01T03:00:00+00:00",
        }
        self.assertEqual({key: details[key] for key in expected}, expected)
        pivots = details["m365_export_parser_manifest"]["row_citation"]["row_pivots"]
        self.assertEqual({key: pivots[key] for key in expected}, expected)
        self.assertTrue(details["validation_checks"]["has_required_field_candidate"])

    def test_cloud_audit_prefers_existing_columns_over_plural_aliases(self) -> None:
        row = {
            "Operation": "FileDeleted", "operation": "", "Operations": "FileViewed",
            "Actor": "first@example.test", "actor": "", "UserIds": "second@example.test",
        }
        details = normalize_cloud_audit(row, source_path="audit.csv")
        self.assertEqual(details["operation"], "FileDeleted")
        self.assertEqual(details["actor"], "first@example.test")

    def test_cloud_export_collects_google_location_activity_and_account_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            write_cloud_export_fixtures(root)
            output = root / "cloud-artifacts.json"

            exit_code = main(["artifacts", str(root), "--kind", "cloud-export", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["kind"], "cloud-export")
            self.assertEqual(payload["provider"]["name"], "cloud-export-artifacts")
            self.assertEqual(payload["summary"]["artifact_count"], 9)
            artifact_types = {artifact["artifact_type"] for artifact in payload["artifacts"]}
            self.assertEqual(
                artifact_types,
                {"cloud-location", "cloud-activity", "cloud-account", "cloud-mail", "cloud-file", "cloud-message", "cloud-audit"},
            )

            location = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "cloud-location")
            self.assertEqual(location["details"]["latitude"], 37.422)
            self.assertEqual(location["details"]["longitude"], -122.0840575)
            self.assertIn("precise-location", location["details"]["risk_flags"])
            self.assertIn("sha256", location["details"]["source_hashes"])

            activity = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "cloud-activity")
            self.assertEqual(activity["details"]["title"], "Searched for incident response checklist")
            self.assertIn("Search", activity["details"]["products"])
            self.assertIn("user-activity", activity["details"]["risk_flags"])

            account = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "cloud-account")
            self.assertEqual(account["details"]["account_email"], "alice@example.com")
            self.assertIn("account-profile", account["details"]["risk_flags"])

            mail = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "cloud-mail")
            self.assertEqual(mail["details"]["service"], "gmail-takeout")
            self.assertEqual(mail["details"]["subject"], "Invoice password review")
            self.assertIn("sensitive-cloud-content", mail["details"]["risk_flags"])
            google_review = mail["details"]["google_takeout_review_profile"]
            self.assertEqual(google_review["profile_version"], "google-takeout-review-v1")
            self.assertEqual(google_review["product_family"], "gmail")
            self.assertTrue(google_review["primary_pivot_present"])
            self.assertIn("message_id", google_review["present_primary_pivots"])
            self.assertEqual(google_review["sidecar_merge_status"], "not-performed")
            self.assertTrue(mail["details"]["validation_checks"]["google_takeout_row_pivot_present"])
            cloud_manifest = mail["details"]["cloud_export_import_manifest"]
            self.assertEqual(cloud_manifest["manifest_version"], "cloud-export-import-manifest-v1")
            self.assertEqual(cloud_manifest["service"], "gmail-takeout")
            self.assertEqual(cloud_manifest["source_viewer_locator"]["viewer"], "cloud-provider-export-row")
            self.assertIn("message_id", cloud_manifest["row_pivots"])
            self.assertEqual(len(cloud_manifest["manifest_sha256"]), 64)
            self.assertEqual(mail["details"]["cloud_export_import_manifest_hash"], cloud_manifest["manifest_sha256"])
            google_manifest = mail["details"]["google_takeout_parser_manifest"]
            self.assertEqual(google_manifest["manifest_version"], "google-takeout-parser-manifest-v1")
            self.assertEqual(google_manifest["service"], "gmail-takeout")
            self.assertEqual(google_manifest["product_family"], "gmail")
            self.assertEqual(google_manifest["row_citation"]["source_viewer_locator"]["viewer"], "google-takeout-product-row")
            self.assertEqual(len(google_manifest["row_citation"]["row_hash"]), 64)
            self.assertIn("message_id", google_manifest["row_citation"]["row_pivots"])
            self.assertEqual(
                mail["details"]["google_takeout_parser_manifest_hash"],
                google_manifest["manifest_sha256"],
            )

            icloud_account_profile = account["details"]["icloud_export_review_profile"]
            self.assertEqual(icloud_account_profile["profile_version"], "icloud-export-review-v1")
            self.assertEqual(icloud_account_profile["product_family"], "account")
            self.assertTrue(icloud_account_profile["primary_pivot_present"])
            self.assertEqual(icloud_account_profile["advanced_data_protection_status"], "not-validated")
            self.assertTrue(account["details"]["validation_checks"]["icloud_row_pivot_present"])
            account_manifest = account["details"]["cloud_export_import_manifest"]
            self.assertEqual(account_manifest["source_viewer_locator"]["viewer"], "cloud-provider-export-row")
            icloud_manifest = account["details"]["icloud_export_parser_manifest"]
            self.assertEqual(icloud_manifest["manifest_version"], "icloud-export-parser-manifest-v1")
            self.assertEqual(icloud_manifest["service"], "apple-export")
            self.assertEqual(icloud_manifest["product_family"], "account")
            self.assertEqual(icloud_manifest["row_citation"]["source_viewer_locator"]["viewer"], "icloud-export-product-row")
            self.assertEqual(len(icloud_manifest["row_citation"]["row_hash"]), 64)
            self.assertIn("account_email", icloud_manifest["row_citation"]["row_pivots"])
            self.assertEqual(
                account["details"]["icloud_export_parser_manifest_hash"],
                icloud_manifest["manifest_sha256"],
            )

            icloud_photo = next(
                artifact
                for artifact in payload["artifacts"]
                if artifact["artifact_type"] == "cloud-file" and artifact["details"]["service"] == "apple-icloud-export"
            )
            self.assertEqual(icloud_photo["details"]["file_name"], "IMG_0001.JPG")
            self.assertEqual(icloud_photo["details"]["icloud_export_review_profile"]["product_family"], "icloud-photos")
            self.assertIn("file_name", icloud_photo["details"]["icloud_export_review_profile"]["present_primary_pivots"])
            photo_manifest = icloud_photo["details"]["icloud_export_parser_manifest"]
            self.assertEqual(photo_manifest["product_family"], "icloud-photos")
            self.assertIn("file_name", photo_manifest["row_citation"]["row_pivots"])
            self.assertEqual(photo_manifest["manifest_sha256"], icloud_photo["details"]["icloud_export_parser_manifest_hash"])

            cloud_file = next(
                artifact
                for artifact in payload["artifacts"]
                if artifact["artifact_type"] == "cloud-file" and artifact["details"]["service"] == "microsoft-onedrive"
            )
            self.assertEqual(cloud_file["details"]["service"], "microsoft-onedrive")
            self.assertEqual(cloud_file["details"]["file_name"], "case.zip")
            self.assertEqual(cloud_file["details"]["owner"], "alice@example.com")
            self.assertEqual(cloud_file["details"]["permission_count"], 2)
            self.assertEqual(cloud_file["details"]["permission_roles"], ["read", "write"])
            self.assertEqual(cloud_file["details"]["sharing_link_count"], 1)
            self.assertEqual(cloud_file["details"]["version_id"], "v3")
            self.assertEqual(cloud_file["details"]["version_count"], 2)
            self.assertEqual(cloud_file["details"]["deleted_status"], "deleted-hint-present")
            self.assertEqual(
                cloud_file["details"]["m365_file_permission_review_profile"]["profile_version"],
                "m365-file-permission-review-profile-v1",
            )
            self.assertEqual(
                cloud_file["details"]["m365_file_state_review_profile"]["profile_version"],
                "m365-file-state-review-profile-v1",
            )
            self.assertTrue(cloud_file["details"]["validation_checks"]["m365_file_permission_review_profile_emitted"])
            self.assertTrue(cloud_file["details"]["validation_checks"]["m365_permission_pivot_present"])
            self.assertTrue(cloud_file["details"]["validation_checks"]["m365_file_state_review_profile_emitted"])
            self.assertTrue(cloud_file["details"]["validation_checks"]["m365_version_or_deleted_state_pivot_present"])
            self.assertIn("reviewable-document-or-archive", cloud_file["details"]["risk_flags"])
            m365_file_profile = cloud_file["details"]["m365_export_review_profile"]
            self.assertEqual(m365_file_profile["profile_version"], "m365-export-review-v1")
            self.assertEqual(m365_file_profile["workload_family"], "onedrive-sharepoint")
            self.assertTrue(m365_file_profile["primary_pivot_present"])
            self.assertIn("file_id", m365_file_profile["present_primary_pivots"])
            self.assertIn("permission_count", m365_file_profile["present_primary_pivots"])
            self.assertIn("version_id", m365_file_profile["present_primary_pivots"])
            self.assertEqual(m365_file_profile["sharepoint_permission_graph_status"], "not-built")
            self.assertTrue(cloud_file["details"]["validation_checks"]["m365_row_pivot_present"])
            cloud_file_manifest = cloud_file["details"]["cloud_export_import_manifest"]
            self.assertEqual(cloud_file_manifest["source_viewer_locator"]["viewer"], "cloud-provider-export-row")
            m365_manifest = cloud_file["details"]["m365_export_parser_manifest"]
            self.assertEqual(m365_manifest["manifest_version"], "m365-export-parser-manifest-v1")
            self.assertEqual(m365_manifest["service"], "microsoft-onedrive")
            self.assertEqual(m365_manifest["workload_family"], "onedrive-sharepoint")
            self.assertEqual(m365_manifest["row_citation"]["source_viewer_locator"]["viewer"], "m365-export-workload-row")
            self.assertEqual(len(m365_manifest["row_citation"]["row_hash"]), 64)
            self.assertIn("file_id", m365_manifest["row_citation"]["row_pivots"])
            self.assertIn("permission_count", m365_manifest["row_citation"]["row_pivots"])
            self.assertIn("sharing_link_count", m365_manifest["row_citation"]["row_pivots"])
            self.assertIn("version_id", m365_manifest["row_citation"]["row_pivots"])
            self.assertIn("deleted_status", m365_manifest["row_citation"]["row_pivots"])
            self.assertEqual(
                cloud_file["details"]["m365_export_parser_manifest_hash"],
                m365_manifest["manifest_sha256"],
            )

            message = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "cloud-message")
            self.assertEqual(message["details"]["service"], "microsoft-teams")
            self.assertEqual(message["details"]["chat_id"], "chat-1")
            self.assertEqual(message["details"]["reply_to_message_id"], "teams-msg-root")
            self.assertEqual(message["details"]["sender"], "alice@example.com")
            self.assertEqual(message["details"]["attachment_count"], 1)
            self.assertEqual(message["details"]["attachment_names"], ["case.zip"])
            self.assertEqual(message["details"]["reaction_count"], 2)
            self.assertEqual(message["details"]["reaction_types"], ["heart", "like"])
            self.assertIn("cloud-message", message["details"]["risk_flags"])
            self.assertEqual(message["details"]["m365_export_review_profile"]["workload_family"], "teams")
            self.assertIn("message_id", message["details"]["m365_export_review_profile"]["present_primary_pivots"])
            self.assertIn("attachment_count", message["details"]["m365_export_review_profile"]["present_primary_pivots"])
            self.assertIn("reaction_count", message["details"]["m365_export_review_profile"]["present_primary_pivots"])
            self.assertEqual(
                message["details"]["teams_message_review_profile"]["profile_version"],
                "teams-message-review-profile-v1",
            )
            self.assertEqual(message["details"]["teams_message_review_profile"]["edited_status"], "edited-hint-present")
            self.assertEqual(
                message["details"]["teams_attachment_review_profile"]["profile_version"],
                "teams-attachment-review-profile-v1",
            )
            self.assertEqual(
                message["details"]["teams_reaction_review_profile"]["profile_version"],
                "teams-reaction-review-profile-v1",
            )
            self.assertTrue(message["details"]["validation_checks"]["teams_message_review_profile_emitted"])
            self.assertTrue(message["details"]["validation_checks"]["teams_attachment_inventory_emitted"])
            self.assertTrue(message["details"]["validation_checks"]["teams_reaction_inventory_emitted"])
            teams_manifest = message["details"]["m365_export_parser_manifest"]
            self.assertEqual(teams_manifest["workload_family"], "teams")
            self.assertIn("message_id", teams_manifest["row_citation"]["row_pivots"])
            self.assertIn("reply_to_message_id", teams_manifest["row_citation"]["row_pivots"])
            self.assertIn("attachment_count", teams_manifest["row_citation"]["row_pivots"])
            self.assertIn("reaction_count", teams_manifest["row_citation"]["row_pivots"])
            self.assertEqual(teams_manifest["manifest_sha256"], message["details"]["m365_export_parser_manifest_hash"])

            slack = next(
                artifact
                for artifact in payload["artifacts"]
                if artifact["artifact_type"] == "cloud-message" and artifact["details"]["service"] == "slack"
            )
            self.assertEqual(slack["details"]["cloud_family"], "collaboration-saas")
            self.assertEqual(slack["details"]["channel_id"], "C123")
            self.assertEqual(slack["details"]["thread_root_id"], "1745640000.000100")
            self.assertEqual(slack["details"]["attachment_count"], 1)
            self.assertEqual(slack["details"]["attachment_names"], ["case-note.txt"])
            self.assertEqual(slack["details"]["reaction_count"], 1)
            self.assertEqual(slack["details"]["reaction_types"], ["eyes"])
            self.assertEqual(
                slack["details"]["collaboration_message_review_profile"]["profile_version"],
                "collaboration-message-review-profile-v1",
            )
            self.assertEqual(
                slack["details"]["collaboration_message_review_profile"]["source_track"],
                "collaboration-saas-export-row",
            )
            self.assertIn(
                "channel_id",
                slack["details"]["collaboration_message_review_profile"]["present_primary_pivots"],
            )
            self.assertTrue(slack["details"]["validation_checks"]["collaboration_message_review_profile_emitted"])
            self.assertTrue(slack["details"]["validation_checks"]["collaboration_thread_or_channel_pivot_present"])
            self.assertTrue(slack["details"]["validation_checks"]["collaboration_attachment_inventory_emitted"])
            self.assertTrue(slack["details"]["validation_checks"]["collaboration_reaction_inventory_emitted"])
            slack_manifest = slack["details"]["cloud_export_import_manifest"]
            self.assertIn("channel_id", slack_manifest["row_pivots"])
            self.assertIn("reaction_count", slack_manifest["row_pivots"])

            audit = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "cloud-audit")
            self.assertEqual(audit["details"]["service"], "microsoft-365")
            self.assertIn("identity-security-event", audit["details"]["risk_flags"])
            self.assertEqual(audit["details"]["m365_export_review_profile"]["workload_family"], "audit")
            audit_manifest = audit["details"]["m365_export_parser_manifest"]
            self.assertEqual(audit_manifest["workload_family"], "audit")
            self.assertIn("operation", audit_manifest["row_citation"]["row_pivots"])


def write_cloud_export_fixtures(root: Path) -> None:
    # Export-root signatures: Takeout archive_browser.html, Purview EDRM
    # Manifest.xml, an iCloud privacy-export segment, Slack users+channels.
    (root / "Takeout").mkdir(parents=True)
    (root / "Takeout" / "archive_browser.html").write_text("<html>Takeout</html>", encoding="utf-8")
    (root / "Microsoft 365").mkdir(parents=True)
    (root / "Microsoft 365" / "Manifest.xml").write_text(
        '<?xml version="1.0"?><Root DataInterchangeType="Update" Description="EDRM"><Batch/></Root>',
        encoding="utf-8",
    )
    (root / "Slack").mkdir(parents=True)
    (root / "Slack" / "users.json").write_text("[]", encoding="utf-8")
    (root / "Slack" / "channels.json").write_text("[]", encoding="utf-8")
    location = root / "Takeout" / "Location History" / "Records.json"
    location.parent.mkdir(parents=True)
    location.write_text(
        json.dumps(
            {
                "locations": [
                    {
                        "timestampMs": "1714093200000",
                        "latitudeE7": 374220000,
                        "longitudeE7": -1220840575,
                        "accuracy": 12,
                        "source": "GPS",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    activity = root / "Takeout" / "My Activity" / "Search" / "MyActivity.json"
    activity.parent.mkdir(parents=True)
    activity.write_text(
        json.dumps(
            [
                {
                    "time": "2026-04-26T01:02:03Z",
                    "title": "Searched for incident response checklist",
                    "products": ["Search"],
                    "details": [{"name": "From your device"}],
                }
            ]
        ),
        encoding="utf-8",
    )
    account = root / "Apple" / "Apple ID Account Information.json"
    account.parent.mkdir(parents=True)
    account.write_text(
        json.dumps({"email": "alice@example.com", "name": "Alice Example", "created": "2024-01-02T03:04:05Z"}),
        encoding="utf-8",
    )

    icloud_photo = root / "Apple" / "iCloud Photos Part 1 of 1" / "photos.json"
    icloud_photo.parent.mkdir(parents=True)
    icloud_photo.write_text(
        json.dumps(
            [
                {
                    "id": "icloud-photo-1",
                    "name": "IMG_0001.JPG",
                    "mimeType": "image/jpeg",
                    "webUrl": "https://www.icloud.com/photos/#IMG0001",
                    "createdTime": "2026-04-26T03:30:00Z",
                    "owner": "alice@example.com",
                }
            ]
        ),
        encoding="utf-8",
    )

    gmail = root / "Takeout" / "Mail" / "gmail-export.json"
    gmail.parent.mkdir(parents=True)
    gmail.write_text(
        json.dumps(
            [
                {
                    "date": "2026-04-26T04:00:00Z",
                    "from": "alice@example.com",
                    "to": "bob@example.com",
                    "subject": "Invoice password review",
                    "snippet": "Please review the invoice password.",
                    "messageId": "gmail-msg-1",
                }
            ]
        ),
        encoding="utf-8",
    )

    onedrive = root / "Microsoft 365" / "OneDrive" / "files.json"
    onedrive.parent.mkdir(parents=True, exist_ok=True)
    onedrive.write_text(
        json.dumps(
            [
                {
                    "id": "file-1",
                    "name": "case.zip",
                    "webUrl": "https://contoso-my.sharepoint.com/personal/alice/Documents/case.zip",
                    "size": 1234,
                    "createdBy": {"user": {"userPrincipalName": "alice@example.com"}},
                    "lastModifiedDateTime": "2026-04-26T05:00:00Z",
                    "versionId": "v3",
                    "versions": [{"id": "v2"}, {"id": "v3"}],
                    "deletedDateTime": "2026-04-26T05:30:00Z",
                    "retentionLabel": "CaseHold",
                    "permissions": [
                        {
                            "id": "perm-1",
                            "roles": ["read"],
                            "grantedTo": {"user": {"userPrincipalName": "bob@example.com"}},
                            "link": {"webUrl": "https://contoso.sharepoint.com/:u:/case-link"},
                        },
                        {
                            "id": "perm-2",
                            "roles": ["write"],
                            "grantedTo": {"user": {"userPrincipalName": "carol@example.com"}},
                        },
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )

    teams = root / "Microsoft 365" / "Teams" / "messages.json"
    teams.parent.mkdir(parents=True, exist_ok=True)
    teams.write_text(
        json.dumps(
            [
                {
                    "createdDateTime": "2026-04-26T06:00:00Z",
                    "lastModifiedDateTime": "2026-04-26T06:05:00Z",
                    "chatId": "chat-1",
                    "replyToId": "teams-msg-root",
                    "id": "teams-msg-1",
                    "from": {"user": {"displayName": "Alice Example", "userPrincipalName": "alice@example.com"}},
                    "messageText": "Incident response Teams message",
                    "attachments": [
                        {
                            "id": "att-1",
                            "name": "case.zip",
                            "contentType": "reference",
                            "contentUrl": "https://contoso.sharepoint.com/case.zip",
                        }
                    ],
                    "reactions": [
                        {"reactionType": "like", "user": {"userPrincipalName": "bob@example.com"}},
                        {"reactionType": "heart", "user": {"userPrincipalName": "carol@example.com"}},
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )

    audit = root / "Microsoft 365" / "Audit" / "audit.json"
    audit.parent.mkdir(parents=True, exist_ok=True)
    audit.write_text(
        json.dumps(
            [
                {
                    "creationTime": "2026-04-26T07:00:00Z",
                    "operation": "UserLoggedIn",
                    "userId": "alice@example.com",
                    "ipAddress": "203.0.113.10",
                    "userAgent": "UnitTest",
                }
            ]
        ),
        encoding="utf-8",
    )

    slack = root / "Slack" / "messages.json"
    slack.parent.mkdir(parents=True, exist_ok=True)
    slack.write_text(
        json.dumps(
            [
                {
                    "timestamp": "2026-04-26T08:00:00Z",
                    "channelId": "C123",
                    "thread_ts": "1745640000.000100",
                    "id": "slack-msg-1",
                    "user": "alice@example.com",
                    "text": "Slack export message",
                    "files": [
                        {
                            "id": "F123",
                            "name": "case-note.txt",
                            "url_private": "https://files.slack.example/case-note.txt",
                        }
                    ],
                    "reactions": [{"name": "eyes", "users": ["bob@example.com"]}],
                }
            ]
        ),
        encoding="utf-8",
    )


if __name__ == "__main__":
    unittest.main()
