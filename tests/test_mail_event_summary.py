"""A stored or received mailbox item does not establish a send action."""

import unittest
from pathlib import Path

from rapidtriage.artifacts.cloud.mail import normalize_cloud_mail
from rapidtriage.core.timeline.artifact_events import extract_artifact_events
from rapidtriage.core.triage_rules.base import RowView
from rapidtriage.core.triage_rules.email import message_time


class MailEventTests(unittest.TestCase):
    def test_summary_uses_the_final_timestamp_kind(self):
        stamp = "2024-05-01T00:00:00Z"
        for key, verb in (("createdDateTime", "생성"), ("receivedDateTime", "수신"), ("sentDateTime", "발송")):
            details = normalize_cloud_mail({key: stamp, "subject": "example"}, source_path="mail.json")
            payload = {"artifacts": [{"path": "demo", "artifact_type": "cloud-mail", "details": details}]}
            event, = extract_artifact_events(payload, Path("demo"))
            self.assertIn(verb, event["summary"])


def test_legacy_mail_projection_keeps_the_original_citation():
    from rapidtriage.api.app.evidence_times import show_evidence_file_times

    sent = "2024-05-01T01:02:03Z"
    source = {"timestamp": sent, "date": sent, "timestamp_raw": sent, "raw": {"sentDateTime": sent}}
    page = {"artifacts": [{"artifact_type": "cloud-mail", "details": source}]}
    show_evidence_file_times({"artifacts": {"cloud-export": page}}, None)
    assert page["artifacts"][0]["details"]["timestamp_kind"] == "sent"
    assert "timestamp_kind" not in source


def test_submit_time_with_an_offset_is_not_lost_on_delivery(tmp_path: Path) -> None:
    from rapidtriage.artifacts.email_pst.pffexport import pffexport_message
    from rapidtriage.artifacts.email_pst.records import message_records

    headers = "Submit time: 2024-05-01T10:02:03+09:00\nDelivery time: 2024-05-01 13:05:06.250+0900\n"
    (tmp_path / "OutlookHeaders.txt").write_text(headers, encoding="utf-8")
    message = pffexport_message(tmp_path, folder="Inbox", deleted="live")
    details = message_records(message, base={"source_path": "mail"})[0].details
    assert details["sent_at"] == "2024-05-01T01:02:03Z"
    assert details["delivery_time"] == "2024-05-01T04:05:06.250000Z"
    assert len(extract_artifact_events({"artifacts": [{"artifact_type": "email-message", "details": details}]}, Path("mail"))) == 1


def test_export_columns_keep_their_clock_role(tmp_path: Path) -> None:
    from rapidtriage.artifacts.email_pst.pffexport import pffexport_message
    from rapidtriage.artifacts.email_pst.records import message_records
    from tests.test_report_file_times import _facts, _report

    sent, arrived = "2024-05-01T01:02:03Z", "2024-05-01T04:05:06Z"
    for key, role, label in (
        ("createdDateTime", "mailbox-item-created", "사서함 항목 생성 시각"),
        ("receivedDateTime", "received", "받은 시각"),
        ("sentDateTime", "sent", "보낸 시각"),
        ("보낸시간", "sent", "보낸 시각"),
        ("Date", "sent", "보낸 시각(내보내기의 날짜 열)"),
        ("time", "recorded", "기록 시각"),
    ):
        details = normalize_cloud_mail({key: sent, "subject": "회의"}, source_path="mail.json")
        row = {"artifact_type": "cloud-mail", "details": details}
        assert details["timestamp_kind"] == role
        assert _facts(_report(tmp_path, row))[label].startswith("2024-05-01 10:02:03")
        if role != "mailbox-item-created":
            view = RowView(kind="cloud-export", collection="artifacts", source_kind="cloud-export", index=0, row=row)
            assert message_time(view) is not None
    (tmp_path / "OutlookHeaders.txt").write_text(f"Subject: 회의\nDelivery time: {arrived}\n", encoding="utf-8")
    message = pffexport_message(tmp_path, folder="Inbox", deleted="live")
    details = message_records(message, base={"source_path": "mail"})[0].details
    assert not details["sent_at"] and details["timestamp"] == arrived
    legacy = {key: value for key, value in details.items() if not key.startswith("timestamp")}
    legacy["sent_at"] = arrived
    for saved in (details, legacy):
        row = {"artifact_type": "email-message", "details": saved}
        assert _facts(_report(tmp_path, row))["배달 시각"].startswith("2024-05-01 13:05:06")
        event, = extract_artifact_events({"artifacts": [row]}, Path("mail"))
        assert event["summary"].startswith("메일 배달")


def test_addresses_and_attachments_keep_their_own_labels(tmp_path: Path) -> None:
    from tests.test_report_file_times import _facts, _report

    for copied in ({"bcc": "가"}, {"cc": "나", "bcc": "가"}):
        details = normalize_cloud_mail({"subject": "회의", "attachments": [{"name": "안내.pdf"}], **copied}, source_path="mail.json")
        row = {"artifact_type": "cloud-mail", "details": details}
        facts = _facts(_report(tmp_path, row))
        assert "받는 사람" not in facts
        assert facts["숨은 참조 (BCC)"] == "가"
        assert facts.get("참조 (CC)") == copied.get("cc")
        assert facts["첨부"] == "1개"
        details["attachments"] = [{"name": "안내.pdf"}]
        assert "안내.pdf" in _facts(_report(tmp_path, row))["첨부 파일"]
