from pathlib import Path

from rapidtriage.artifacts.mobile.collector.exports import collect_mobile_export


def test_unterminated_csv_keeps_only_complete_records_and_reports_start_line(tmp_path: Path) -> None:
    path = tmp_path / "sms.csv"
    path.write_text('Sender,Text\nA,"MINT\ncomplete"\n\nB,"half\nC,TAIL\n', encoding="utf-8")
    message, source, _ = collect_mobile_export(path)
    assert message.details["message_text"] == "MINT\ncomplete"
    assert source.details["coverage_status"] == "partial"
    assert "line 5" in source.details["source_read_errors"][0]
