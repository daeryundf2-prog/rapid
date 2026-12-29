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


@pytest.mark.parametrize("text", ["MINT,", ",MINT", "MINT,MINT", "MINT,TAIL"])
def test_duplicate_columns_preserve_each_value_and_report_conflict(tmp_path: Path, text: str) -> None:
    path = tmp_path / "sms.csv"
    path.write_text(f"Sender,Text,Text,Timestamp,Time Stamp\nA,{text},2025-01-01T01:01:01Z,\n", encoding="utf-8")
    message, source, _ = collect_mobile_export(path)
    assert message.details["message_text"] == "MINT"
    assert message.details["timestamp"] == "2025-01-01T01:01:01+00:00"
    columns = message.details["raw"]["duplicatecolumns"]
    assert [item["column"] for item in columns] == [2, 3, 4, 5]
    assert [item["header"] for item in columns] == ["Text", "Text", "Timestamp", "Time Stamp"]
    assert [item["value"] for item in columns] == [*text.split(","), "2025-01-01T01:01:01Z", ""]
    assert (source.details["coverage_status"] == "partial") == ("TAIL" in text)
    if "TAIL" in text:
        assert "conflicting columns" in source.details["source_read_errors"][0]


@pytest.mark.parametrize("extra", ["Filename", "URL", "Latitude,Longitude", "Path", "URI", "Media Path"])
def test_empty_auxiliary_fields_do_not_decide_the_contact_kind(tmp_path: Path, extra: str) -> None:
    path = tmp_path / "contacts.csv"
    path.write_text(f"Name,Mobile,{extra}\nA,123456, \n", encoding="utf-8")
    contact, _, _ = collect_mobile_export(path)
    assert contact.artifact_type == "mobile-contact"
    assert contact.details["phone_number"] == "123456"


def test_contact_fallbacks_trim_candidates_without_changing_raw(tmp_path: Path) -> None:
    path = tmp_path / "contacts.csv"
    path.write_text("Display Name,First Name,Last Name,Phone,Mobile,Email,Mail\n , 가 , 나 , , 123456 , , x@example.invalid \n", encoding="utf-8")
    contact, _, _ = collect_mobile_export(path)
    assert contact.details["contact_name"] == "나가"
    assert contact.details["phone_number"] == "123456"
    assert contact.details["email"] == "x@example.invalid"
    assert contact.details["raw"]["firstname"] == " 가 "
    assert contact.details["raw"]["phone"] == " "


@pytest.mark.parametrize("column", ["Date", "Time", "Timestamp-Date"])
def test_date_only_timestamp_yields_to_same_event_instant(tmp_path: Path, column: str) -> None:
    path = tmp_path / "sms.csv"
    path.write_text(f"Sender,Text,{column},Timestamp\nA,MINT,2025-02-01T10:00:00Z,2025-02-01\n", encoding="utf-8")
    message, _, _ = collect_mobile_export(path)
    assert message.details["timestamp"] == "2025-02-01T10:00:00+00:00"
    assert message.details["raw"]["timestamp"] == "2025-02-01"
