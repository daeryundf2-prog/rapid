import csv
import json
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar

from rapidtriage.artifacts.cloud.provider import CloudExportProvider
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.timeline import run_timeline


class CollectionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def put(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        return path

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
        with self.put(name, "").open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(row))
            writer.writeheader()
            writer.writerow(row)

    def test_audit_timeline(self):
        self.put("a.json", json.dumps({"Records": [self.aws]}))
        self.put("g.json", json.dumps([self.gcp]))
        self.put("z.json", json.dumps([self.azure]))
        self.export_csv(self.audit)
        data = run_artifact_collection(
            self.root, kind="cloud-export", records_path=self.root / "rows.jsonl"
        )
        manifest = self.put("manifest.json", json.dumps(data))
        timeline = run_timeline(root=self.root, artifacts_inputs=[manifest])
        self.assertEqual(len(timeline["events"]), 4)
