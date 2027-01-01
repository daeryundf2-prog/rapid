"""A stored or received mailbox item does not establish a send action."""

import json
import re
from pathlib import Path

from rapidtriage.artifacts.cloud.mail import normalize_cloud_mail
from rapidtriage.core.case_report import build_case_report_markdown


def _report(folder: Path, row: dict) -> str:
    file = folder / "rapidtriage-artifacts-x.json"
    file.write_text(json.dumps({"command": "artifacts", "kind": "x", "artifacts": [row]}, ensure_ascii=False), encoding="utf-8")
    item = {
        "bookmark_id": "B-1", "summary": "s", "tags": [], "note": "", "review": {"status": "relevant", "include_in_report": True},
        "reference": {"command": "artifacts", "file": str(file), "pointer": "/artifacts/0"},
        "evidence": {"name": "a", "path": "/e/a", "size": 1, "hashes": {"sha256": "ab"}},
    }
    return build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest={"items": [item]})


def _facts(report: str) -> dict[str, str]:
    block = report.split("### 2.1 ", 1)[1].split("\n#", 1)[0]
    return dict(re.findall(r"^\| ([^|]+) \| (.*) \|$", block, re.MULTILINE))


def test_addresses_and_attachments_keep_their_own_labels(tmp_path: Path) -> None:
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
