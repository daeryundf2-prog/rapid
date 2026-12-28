"""A stored or received mailbox item does not establish a send action."""

import unittest
from pathlib import Path

from rapidtriage.artifacts.cloud.mail import normalize_cloud_mail
from rapidtriage.core.timeline.artifact_events import extract_artifact_events


class MailEventTests(unittest.TestCase):
    def test_summary_uses_the_final_timestamp_kind(self):
        stamp = "2024-05-01T00:00:00Z"
        for key, verb in (("createdDateTime", "생성"), ("receivedDateTime", "수신"), ("sentDateTime", "발송")):
            details = normalize_cloud_mail({key: stamp, "subject": "example"}, source_path="mail.json")
            payload = {"artifacts": [{"path": "demo", "artifact_type": "cloud-mail", "details": details}]}
            event, = extract_artifact_events(payload, Path("demo"))
            self.assertIn(verb, event["summary"])
