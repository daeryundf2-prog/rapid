from pathlib import Path

import pytest

from rapidtriage.artifacts.mobile.collector.exports import collect_mobile_export


def messages(path: Path, text: str) -> tuple[list[tuple[str, str]], dict[str, object]]:
    path.write_text(text, encoding="utf-8")
    records = list(collect_mobile_export(path))
    source = next(record.details for record in records if record.artifact_type == "mobile-export-source")
    return [(r.details["sender"], r.details["message_text"]) for r in records if r.artifact_type == "mobile-message"], source


def test_unclosed_quote_keeps_later_messages_with_their_senders(tmp_path: Path) -> None:
    rows = 'Sender,Text,Seen\nA,"MINT\ncomplete",1\n\nB,"half,2\nC,TAIL,3\nD,"x, y",4\nE,END,5\n'
    found, source = messages(tmp_path / "sms.csv", rows)
    assert found == [("A", "MINT\ncomplete"), ("B", "half,2"), ("C", "TAIL"), ("D", "x, y"), ("E", "END")]
    assert source["coverage_status"] == "partial"
    assert "line 5" in source["source_read_errors"][0]


def test_last_message_cut_inside_its_quotes_stays_with_its_lines(tmp_path: Path) -> None:
    found, source = messages(tmp_path / "sms.csv", 'Sender,Text,Seen\nA,MINT,1\nB,"half\nmore words')
    assert found == [("A", "MINT"), ("B", "half\nmore words")]
    assert "line 3" in source["source_read_errors"][0]


@pytest.mark.parametrize("cell", ['"he said "hi" to me"', '"first\nsecond "part", and more"', '"MINT" ', '"say \\"hi\\" now"'])
def test_unescaped_quotes_inside_a_text_do_not_end_the_import(tmp_path: Path, cell: str) -> None:
    found, source = messages(tmp_path / "sms.csv", f"Sender,Text,Seen\nA,{cell},1\nB,TAIL,2\n")
    assert [sender for sender, _ in found] == ["A", "B"]
    assert found[1] == ("B", "TAIL")
    assert source["coverage_status"] == "vendor-export-import"


@pytest.mark.parametrize("name,kind,text", [
    ("files.json", "mobile-file", '[{"path": null, "sha256": "aa", "size": 1}, {"path": "", "sha256": "bb", "size": 2}]'),
    ("export.csv", "mobile-media", "Media Path,Phone,Size\n,010-1234-5678,1\n/a.jpg,010-1234-5678,1\n"),
    ("export.csv", "mobile-location", "Latitude,Longitude,Email\n,,a@b.invalid\n37,127,a@b.invalid\n"),
    ("export.json", "mobile-media", '[{"mimetype": null, "width": 10}, {"mime": "", "height": 3}]'),
])
def test_rows_with_an_empty_path_or_type_stay_in_the_import(tmp_path: Path, name: str, kind: str, text: str) -> None:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    assert [record.artifact_type for record in collect_mobile_export(path)][:2] == [kind, kind]


def test_repeated_columns_of_another_table_are_no_read_error(tmp_path: Path) -> None:
    path = tmp_path / "settings.csv"
    path.write_text("Key,Value,Value\na,1,2\n", encoding="utf-8")
    assert list(collect_mobile_export(path)) == []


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
def test_duplicate_columns_preserve_each_value(tmp_path: Path, text: str) -> None:
    path = tmp_path / "sms.csv"
    path.write_text(f"Sender,Text,Text,Timestamp,Time Stamp\nA,{text},2025-01-01T01:01:01Z,\n", encoding="utf-8")
    message, source, _ = collect_mobile_export(path)
    first, second = text.split(",")
    assert message.details["message_text"] == (second or first)
    assert message.details["timestamp"] == "2025-01-01T01:01:01+00:00"
    raw = message.details["raw"]
    assert [raw[f"textcolumn{number}"] for number in (2, 3)] == [first, second]
    assert source.details["coverage_status"] == "vendor-export-import"


def test_columns_of_a_json_record_that_read_as_one_keep_both_values(tmp_path: Path) -> None:
    path = tmp_path / "sms.json"
    path.write_text('[{"sender": "A", "Message Text": "MINT", "message_text": "TAIL"}, {"sender": "B", "Message Text": "MINT", "message_text": null}]', encoding="utf-8")
    first, second = [record for record in collect_mobile_export(path) if record.artifact_type == "mobile-message"]
    assert {"MINT", "TAIL"} <= set(first.details["raw"].values())
    assert second.details["message_text"] == "MINT"


def test_unclosed_quote_below_a_title_keeps_later_messages(tmp_path: Path) -> None:
    rows = 'Messages of the phone\nSender,Text,Seen\nA,"half,1\nB,TAIL,2\n'
    found, _ = messages(tmp_path / "sms.csv", rows)
    assert found == [("A", "half,1"), ("B", "TAIL")]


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


@pytest.mark.parametrize("column,value,expected", [
    ("Time", "10:00:00", "2025-02-01T10:00:00"),
    ("Date", "2025-01-31T23:30:00Z", "2025-01-31T23:30:00+00:00"),
    ("Date", "2025-02-07 11:00", "2025-02-01"),
    ("Time", "1", "2025-02-01"),
])
def test_date_only_timestamp_takes_only_a_clock_of_the_same_event(tmp_path: Path, column: str, value: str, expected: str) -> None:
    path = tmp_path / "sms.csv"
    path.write_text(f"Sender,Text,Timestamp,{column}\nA,MINT,2025-02-01,{value}\n", encoding="utf-8")
    message, _, _ = collect_mobile_export(path)
    assert message.details["timestamp"] == expected
