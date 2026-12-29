from pathlib import Path

import pytest

from rapidtriage.artifacts.mobile.collector.exports import collect_mobile_export


def test_unterminated_csv_keeps_only_complete_records_and_reports_start_line(tmp_path: Path) -> None:
    path = tmp_path / "sms.csv"
    path.write_text('Sender,Text\nA,"MINT\ncomplete"\n\nB,"half\nC,TAIL\n', encoding="utf-8")
    message, source, _ = collect_mobile_export(path)
    assert message.details["message_text"] == "MINT\ncomplete"
    assert source.details["coverage_status"] == "partial"
    assert "line 5" in source.details["source_read_errors"][0]


@pytest.mark.parametrize("data", ["Mobile,Mail\n123456,a@example.invalid", "Mobile\n123456", "Mail\na@example.invalid"])
def test_contact_export_without_a_name_column(tmp_path: Path, data: str) -> None:
    path = tmp_path / "contacts.csv"
    path.write_text(data, encoding="utf-8")
    contact, source, _ = collect_mobile_export(path)
    assert contact.artifact_type == "mobile-contact"
    assert contact.details["contact_name"] == ""
    assert contact.details["phone_number"] == ("123456" if "Mobile" in data else "")
    assert contact.details["email"] == ("a@example.invalid" if "Mail" in data else "")
    assert source.details["row_count"] == 1
