import csv
import json
from typing import ClassVar

from rapidtriage.artifacts.cloud.provider import CloudExportProvider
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

    header = "CreationTime,Operation,UserId,ClientIP,ObjectId\n"

    good = "2025-01-01T01:00:00,FileAccessed,u,192.0.2.1,/a\n"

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
