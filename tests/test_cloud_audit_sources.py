import csv
import json
import zipfile
from typing import ClassVar

from rapidtriage.artifacts.cloud.provider import CloudExportProvider
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.timeline import run_timeline
from tests.test_export_row_readers import TemporaryRoot


class CloudAuditTests(TemporaryRoot):
    stamp = "2025-01-02T10:00:00.123+09:00"
    ip = "192.0.2.9"
    aws: ClassVar[dict] = {
        "eventSource": "s3.amazonaws.com",
        "eventName": "GetObject",
        "eventTime": stamp,
        "sourceIPAddress": ip,
        "userIdentity": {"type": "IAMUser", "userName": "u", "arn": "arn:test:user/u"},
    }
    audit: ClassVar[dict] = {
        "CreationTime": "2025-01-02T01:00:00",
        "UserId": "u@example.test",
        "Operation": "FileAccessed",
        "ClientIP": ip,
        "ObjectId": "/demo",
    }
    gcp: ClassVar[dict] = {
        "timestamp": stamp,
        "protoPayload": {
            "serviceName": "storage.googleapis.com",
            "methodName": "storage.objects.get",
            "authenticationInfo": {"principalEmail": "u@example.test"},
            "requestMetadata": {"callerIp": ip},
            "resourceName": "/docs/a",
        },
    }
    azure: ClassVar[dict] = {
        "operationName": {"value": "Example.Read"},
        "caller": "u@example.test",
        "eventTimestamp": stamp,
        "httpRequest": {"clientIpAddress": ip},
        "resourceId": "/demo",
    }

    def collect(self):
        return [r.details for r in CloudExportProvider().collect(self.root)]

    def export_csv(self, row, name="audit.csv"):
        with self.write(name, "").open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(row))
            writer.writeheader()
            writer.writerow(row)

    def test_audit_timeline(self):
        self.write("a.json", json.dumps({"Records": [self.aws]}))
        self.write("g.json", json.dumps([self.gcp]))
        self.write("z.json", json.dumps([self.azure]))
        self.export_csv(self.audit)
        data = run_artifact_collection(self.root, kind="cloud-export", records_path=self.root / "rows.jsonl")
        manifest = self.write("manifest.json", json.dumps(data))
        timeline = run_timeline(root=self.root, artifacts_inputs=[manifest])
        self.assertEqual(len(timeline["events"]), 4)

    def test_wall_clock_time_zone(self):
        from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events

        self.write("a.json", json.dumps([dict(self.aws, eventTime="2025-01-02T01:00:00")]))
        (row,) = self.collect()
        (event,) = iter_artifact_detail_events("cloud-iaas-audit", row)
        self.assertEqual(event["timezone"], "local-unknown")
        self.assertEqual(event["timestamp"], "2025-01-02T01:00:00")

    header = "CreationTime,Operation,UserId,ClientIP,ObjectId\n"
    good = "2025-01-01T01:00:00,FileAccessed,u,192.0.2.1,/a\n"

    def test_unfinished_csv_quote(self):
        self.write(
            "a.csv",
            self.header + self.good + '2025-01-02T01:00:00,FileAccessed,"x,192.0.2.1,/b\n' + self.good,
        )
        rows = self.collect()
        self.assertEqual([r["actor"] for r in rows if "actor" in r], ["u", "u"])
        self.assertIn("x,192.0.2.1,/b", str(rows[1]["raw"]))
        self.assertIn("never closes", str(rows[-1]))

    def test_short_csv_row(self):
        self.write(
            "a.csv",
            self.header
            + self.good
            + "2025-01-02T01:00:00,FileAccessed,192.0.2.2,/b\n"
            + self.good.replace(",u,", ',"line\nbreak",')
            + self.good.replace(",u,", ",,"),
        )
        rows = self.collect()
        self.assertEqual([r.get("actor", "") for r in rows], ["u", "", "line\nbreak", ""])
        self.assertFalse(rows[1].get("ip_address"))
        self.assertEqual(rows[1]["csv_row_index"], 1)
        self.assertEqual(rows[1]["raw"]["UserId"], "192.0.2.2")
        self.assertEqual(rows[1]["failed_row_count"], 1)

    def test_long_audit_head(self):
        first = dict(self.aws, requestParameters={"note": "a" * 66000})
        self.write(
            "a.json",
            json.dumps({"Records": [first, dict(self.aws, eventName="ListBuckets")]}),
        )
        self.assertEqual([r["operation"] for r in self.collect()], ["GetObject", "ListBuckets"])

    def test_cut_before_first_audit_field(self):
        from unittest.mock import patch

        for event in (self.aws, self.gcp):
            first = {"metadata": {"text": "x" * 71000}, **event}
            for payload in ({"Records": [first, event]}, [first, event]):
                self.write("a.json", json.dumps(payload))
                rows = self.collect()
                self.assertEqual([row["source_index"] for row in rows], [0, 1])
                self.assertEqual(rows[0]["actor"], rows[1]["actor"])
                with patch("rapidtriage.artifacts.cloud.collection.AUDIT_HEAD_LIMIT", 70000):
                    notices = self.collect()
                if isinstance(payload, dict):
                    self.assertEqual([notice["bytes_read"] for notice in notices], [70000])
                    self.assertIn("a.json", notices[0]["reason_ko"])
                else:
                    self.assertEqual(notices, [])

    def test_large_other_json_is_no_unread_audit(self):
        from unittest.mock import patch

        text = "x" * 90000
        for payload in ({"cache": text, "v": 1}, [{"name": text}], {"items": [{"blob": text}]}, {"a": text, "query": "operationName"}):
            self.write("a.json", json.dumps(payload))
            for limit in (70000, 8 * 1024 * 1024):
                with patch("rapidtriage.artifacts.cloud.collection.AUDIT_HEAD_LIMIT", limit):
                    self.assertEqual(self.collect(), [])

    def test_mixed_audits(self):
        for payload in (
            [self.audit, self.aws],
            [self.aws, self.audit],
            {"Records": [{}, self.aws]},
        ):
            with self.subTest(first=type(payload)):
                self.write("a.json", json.dumps(payload))
                rows = self.collect()
                events = {r["operation"]: r for r in rows if r.get("operation")}
                self.assertEqual(events["GetObject"]["actor"], "arn:test:user/u")
                if isinstance(payload, list):
                    self.assertEqual(events["FileAccessed"]["timestamp"], "2025-01-02T01:00:00+00:00")
                    self.assertEqual(events["FileAccessed"]["actor"], "u@example.test")
                else:
                    self.assertEqual(rows[-1]["failed_row_indexes"], [0])
                self.assertTrue(all(r["timestamp"] and r["ip_address"] == self.ip for r in events.values()))

    def test_audit_array_position(self):
        self.write(
            "a.json",
            json.dumps({"Records": [self.aws, None, dict(self.aws, eventName="ListBuckets")]}),
        )
        rows = self.collect()
        self.assertEqual(rows[1]["source_index"], 2)
        self.assertEqual(rows[-1]["failed_row_indexes"], [1])

    def test_audit_head_limit(self):
        from unittest.mock import patch

        self.write(
            "a.json",
            json.dumps({"Records": [dict(self.aws, requestParameters={"note": "a" * 71000})]}),
        )
        with patch("rapidtriage.artifacts.cloud.collection.AUDIT_HEAD_LIMIT", 70000):
            (report,) = self.collect()
        self.assertIn("a.json", report["reason_ko"])
        self.assertEqual(report["bytes_read"], 70000)

    def test_stored_archive_requires_its_own_audit_schema(self):
        self.write("Takeout/archive_browser.html", "<html/>")
        path = self.write("Takeout/Drive/store.zip", b"")
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("products.csv", "id,name,size\n1,Widget,9")
            archive.writestr("audit.csv", self.header + self.good)
            archive.writestr("events.json", json.dumps({"Records": [self.aws]}))
        rows = list(CloudExportProvider().collect(self.root))
        self.assertEqual([r.artifact_type for r in rows], ["cloud-export-archive", "cloud-audit", "cloud-iaas-audit"])
        self.assertEqual([r.details["cloud_export_provider_family"] for r in rows[1:]], ["microsoft-365", "iaas-cloud"])
        self.assertEqual([r.details["archive_entry_name"] for r in rows[1:]], ["audit.csv", "events.json"])

    def test_directory_audit(self):
        self.write("Export Summary 1.csv", "a,b\n1,2\n")
        user = {"userPrincipalName": "u@example.test", "ipAddress": self.ip}
        action = {"activityDateTime": self.stamp, "activityDisplayName": "Update user"}
        self.write(
            "Audit/directory.json",
            json.dumps({"value": [dict(action, initiatedBy={"user": user})]}),
        )
        self.export_csv({**action, **user}, "Audit/directory.csv")
        rows = self.collect()
        self.assertEqual(
            [(r["operation"], r["ip_address"], r["actor"]) for r in rows],
            [("Update user", self.ip, "u@example.test")] * 2,
        )
        self.assertTrue(all(r["timestamp"] for r in rows))

    def test_inner_audit_fields(self):
        outer = dict(
            CreationDate=self.audit["CreationTime"],
            UserIds="u",
            Operations="FileAccessed",
            AuditData=json.dumps(self.audit),
        )
        self.export_csv(outer)
        (row,) = self.collect()
        self.assertEqual((row["ip_address"], row["object_id"], row["actor"]), (self.ip, "/demo", "u"))
        self.export_csv(dict(outer, ClientIP="192.0.2.1", ObjectId="/other"))
        (row,) = self.collect()
        self.assertEqual((row["ip_address"], row["object_id"]), ("192.0.2.1", "/other"))

    def test_audit_identity_fallbacks(self):
        aws = dict(
            self.aws,
            userIdentity={"userName": "u"},
            requestParameters={"userName": "target"},
        )
        proto = dict(
            self.gcp["protoPayload"],
            authenticationInfo={"principalSubject": "user:u@example.test"},
        )
        self.write("a.json", json.dumps([aws, dict(self.gcp, protoPayload=proto)]))
        self.export_csv(
            {
                "Event source": "s3.amazonaws.com",
                "Event name": "GetObject",
                "Event time": self.stamp,
                "Source IP address": self.ip,
                "User name": "u",
                "AWS region": "us-east-1",
            }
        )
        self.assertCountEqual([r["actor"] for r in self.collect()], ["u", "u", "user:u@example.test"])

    def test_sign_in_address(self):
        row = {
            "operationName": "Sign-in activity",
            "time": self.stamp,
            "resourceId": "/t",
            "properties": {"userPrincipalName": "u@example.test", "ipAddress": self.ip},
        }
        self.write(
            "a.json",
            json.dumps({"Records": [row, dict(row, operationName="Example.Write")]}),
        )
        self.assertEqual([r["ip_address"] for r in self.collect()], [self.ip, ""])

    def test_fractional_time(self):
        times = ["2025-01-02T01:00:00.123456700Z", "2025-01-02T01:00:00.123456800Z"]
        self.write("a.json", json.dumps([dict(self.gcp, timestamp=t) for t in times]))
        self.assertEqual(
            [r["timestamp"] for r in self.collect()],
            [t.replace("Z", "+00:00") for t in times],
        )

    def test_short_rows_that_line_up(self):
        self.write("a.csv", self.header + self.good + "2025-01-02T01:00:00,FileAccessed,v,[2001:db8::1]:443\n")
        row = self.collect()[1]
        self.assertEqual((row["actor"], row["ip_address"]), ("v", "[2001:db8::1]:443"))
        self.assertEqual(row["csv_missing_columns"], ["ObjectId"])

    def test_short_row_uses_the_position_of_the_object_url(self):
        self.write(
            "audit.csv",
            "CreationTime,Operation,ClientIP,UserId,ObjectId,Notes\n"
            "2025-02-03T04:05:06Z,FileDownloaded,192.0.2.4,u@example.test,https://example.test/report.pdf\n"
            "2025-02-03T04:07:06Z,FileDeleted,192.0.2.4,u@example.test,https://example.test/report.pdf\n"
            "2025-02-03T04:08:06Z,FileDeleted,192.0.2.4,https://example.test/report.pdf,https://example.test/next\n"
            "2025-02-03T04:09:06Z,FileDeleted,192.0.2.4,u@example.test,free text\n",
        )
        first, second, shifted, uncertain = self.collect()
        for row in (first, second):
            self.assertEqual((row["actor"], row["csv_missing_columns"]), ("u@example.test", ["Notes"]))
        for row in (shifted, uncertain):
            self.assertEqual(row["failed_row_count"], 1)
            self.assertIn("UserId", row["raw"])
            self.assertNotIn("actor", row)

    def test_only_aligned_short_rows_resolve_date_order(self):
        from rapidtriage.core.timeline import extract_artifact_events

        first = "03/04/2025 04:05:06,FileDownloaded,u@example.test,192.0.2.4,https://example.test/a\n"
        shifted = "04/23/2025 04:06:06,FileDeleted,192.0.2.4,https://example.test/a\n"
        last = "23/04/2025 04:07:06,FileDeleted,u@example.test,192.0.2.4\n"
        self.write("audit.csv", self.header + first + shifted)
        self.assertEqual(self.collect()[0]["timestamp_status"], "day-month-order-unrecorded")
        self.write("audit.csv", self.header + first + shifted + last)
        rows = [row.to_dict() for row in CloudExportProvider().collect(self.root)]
        self.assertEqual(rows[1]["details"]["failed_row_count"], 1)
        self.assertEqual(rows[2]["details"]["csv_missing_columns"], ["ObjectId"])
        events = extract_artifact_events({"kind": "cloud-export", "artifacts": rows}, self.root / "rows.json")
        self.assertEqual([e["timestamp"][:10] for e in events], ["2025-04-03", "2025-04-23"])

    def test_stray_csv_quotes(self):
        stray = self.good.replace("FileAccessed", '"File"Accessed')
        joined = self.good.replace(",u,", ',"x,') + self.good.replace(",u,", ',"y",')
        self.write("a.csv", self.header + stray + joined + self.good.replace(",u,", ",z,"))
        rows = self.collect()
        self.assertEqual([r.get("actor", "") for r in rows[:4]], ["u", "", "y", "z"])
        self.assertIn("x,192.0.2.1", str(rows[1]["raw"]))

    def test_lines_joined_by_a_stray_quote_are_reported_with_their_text(self):
        joined = self.good.replace(",u,", ',"x,') + self.good.replace(",u,", ',y","w,')
        self.write("a.csv", self.header + self.good + joined + self.good.replace(",u,", ",z,"))
        rows = self.collect()
        self.assertEqual([r.get("actor", "") for r in rows[:3]], ["u", "", "z"])
        self.assertIn(repr(joined), str(rows[1]["raw"]))

    def test_carriage_return_csv(self):
        self.write("a.csv", "").write_bytes((self.header + self.good).replace("\n", "\r").encode())
        self.assertEqual([r["actor"] for r in self.collect()], ["u"])

    def test_sparse_audit_row(self):
        self.write("a.json", json.dumps([self.aws, {"eventName": "X", "eventTime": self.stamp}]))
        self.assertEqual([r.get("operation") for r in self.collect()], ["GetObject", "X"])

    def test_schema_behind_long_member(self):
        proto = {"methodName": "m.get", "request": "a" * 70000, "serviceName": "s"}
        self.write("a.json", json.dumps([{"protoPayload": proto, "timestamp": self.stamp}]))
        self.assertEqual([r["operation"] for r in self.collect()], ["m.get"])

    def test_activity_with_mail_keys(self):
        from rapidtriage.artifacts.cloud.classification import detect_export_type

        row = {"header": "Search", "title": "a", "time": self.stamp}
        rows = [row, dict(row, messageId="1", subject="s")]
        self.assertEqual(detect_export_type("google-takeout/My Activity/a.json", rows, family="google"), "google-activity")
