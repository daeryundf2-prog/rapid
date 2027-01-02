import hashlib
import json
from pathlib import Path

import pytest

from rapidtriage.cli import main
from rapidtriage.core.audit import audit_path_for


@pytest.mark.parametrize("collision", ["artifacts", "report", "audit", "records", "evidence", "hardlink", "same"])
def test_timeline_refuses_colliding_files_before_writing(tmp_path: Path, collision: str) -> None:
    root = tmp_path / "evidence"
    root.mkdir()
    original = root / "자료.txt"
    original.write_bytes(b"original")
    output = tmp_path / "timeline.json"
    report = tmp_path / "timeline.md"
    files, docs = tmp_path / "files.json", tmp_path / "docs.json"
    artifacts = audit_path_for(output) if collision == "audit" else tmp_path / "artifacts.json"
    records = tmp_path / "rows.jsonl"
    files.write_text('{"command":"files"}', encoding="utf-8")
    docs.write_text('{"command":"docs"}', encoding="utf-8")
    artifacts.write_text(json.dumps({"command": "artifacts", "records_file": records.name}), encoding="utf-8")
    records.write_text('{"artifact_type":"usn-record","details":{"timestamp":"2024-01-01T01:00:00Z"}}\n', encoding="utf-8")
    if collision == "hardlink":
        output.hardlink_to(original)
    output = {"artifacts": artifacts, "records": records, "evidence": original}.get(collision, output)
    report = {"report": files, "same": output}.get(collision, report)

    def contents() -> dict[Path, bytes]:
        return {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}

    before = contents()
    with pytest.raises(SystemExit) as error:
        main(["timeline", str(root), "--files", str(files), "--docs", str(docs), "--artifacts", str(artifacts),
              "--output", str(output), "--report", str(report)])
    assert error.value.code == 2
    assert contents() == before


@pytest.mark.parametrize("target", ["summary", "timeline"])
def test_timeline_export_cannot_replace_its_inputs(tmp_path: Path, target: str) -> None:
    timeline = tmp_path / "timeline.json"
    timeline.write_text('{"events":[]}', encoding="utf-8")
    summary = tmp_path / "rapidtriage-run-summary.json"
    summary.write_text(json.dumps({"outputs": {"timeline": str(timeline)}}), encoding="utf-8")
    output = summary if target == "summary" else timeline
    before = output.read_bytes()
    with pytest.raises(SystemExit) as error:
        main(["timeline-export", str(tmp_path), "--output", str(output)])
    assert error.value.code == 2
    assert output.read_bytes() == before


def test_repeat_export_from_json_inputs_without_scanning_the_working_directory(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    args = ["timeline"]
    for command in ("files", "docs", "artifacts"):
        path = tmp_path / f"{command}.json"
        path.write_text(json.dumps({"command": command}), encoding="utf-8")
        args.extend([f"--{command}", str(path)])
    assert main(args) == 0
    assert main(args) == 0
    audit = json.loads(audit_path_for(Path("rapidtriage-timeline.json")).read_text(encoding="utf-8"))
    assert audit["provenance"]["input_root"] is None
    assert len(audit["provenance"]["input_files"]) == 3
    with pytest.raises(SystemExit) as error:
        main([*args, "--output", "docs.json"])
    assert error.value.code == 2
    assert json.loads(Path("docs.json").read_text(encoding="utf-8")) == {"command": "docs"}


def test_own_timeline_in_the_evidence_folder_is_refreshed_and_a_changed_file_stays(tmp_path: Path) -> None:
    (tmp_path / "note.txt").write_bytes(b"note")
    output = tmp_path / "timeline.json"
    args = ["timeline", str(tmp_path), "--output", str(output)]
    assert main(args) == 0
    assert main(args) == 0
    output.write_bytes(b"other content")
    with pytest.raises(SystemExit) as error:
        main(args)
    assert error.value.code == 2
    assert output.read_bytes() == b"other content"


def test_short_stream_survives_in_the_timeline_and_is_disclosed(tmp_path: Path) -> None:
    from rapidtriage.core.run.steps import apply_row_truncation_warnings

    root = tmp_path / "evidence"
    root.mkdir()
    artifacts = tmp_path / "artifacts.json"
    artifacts.write_text('{"command":"artifacts","record_count":3,"records_file":"rows.jsonl"}', encoding="utf-8")
    row = '{"artifact_type":"usn-record","details":{"timestamp":"2024-01-01T01:00:00Z"}}'
    (tmp_path / "rows.jsonl").write_text(f"{row}\n{row[:50]}", encoding="utf-8")
    output = tmp_path / "out.json"
    assert main(["timeline", str(root), "--artifacts", str(artifacts), "--output", str(output)]) == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert len(payload["events"]) == 1
    assert payload["summary"]["missing_artifact_row_count"] == 2
    assert "2행을 읽지 못해" in (tmp_path / "out-report.md").read_text(encoding="utf-8")
    step = {"name": "timeline"}
    apply_row_truncation_warnings([step], timeline_payload=payload, docs_payload={})
    assert step["warning_level"] == "warning"
    assert "2행" in step["warning_messages"][0]


def test_missing_record_stream_leaves_previous_timeline_intact(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    root.mkdir()
    artifacts = tmp_path / "artifacts.json"
    artifacts.write_text('{"command":"artifacts","record_count":2,"records_file":"rows.jsonl"}', encoding="utf-8")
    output = tmp_path / "out.json"
    output.write_bytes(b"previous")
    with pytest.raises(SystemExit) as error:
        main(["timeline", str(root), "--artifacts", str(artifacts), "--output", str(output)])
    assert error.value.code == 2
    assert output.read_bytes() == b"previous"
    assert not audit_path_for(output).exists()


def test_report_path_cannot_be_the_directory_of_the_timeline(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    root.mkdir()
    report = tmp_path / "report"
    with pytest.raises(SystemExit) as error:
        main(["timeline", str(root), "--output", str(report / "out.json"), "--report", str(report)])
    assert error.value.code == 2
    assert not report.exists()


def test_json_only_audit_hashes_the_stream_used_to_build_the_timeline(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    Path("files.json").write_bytes(b'{"command":"files"}')
    Path("docs.json").write_bytes(b'{"command":"docs"}')
    Path("artifacts.json").write_bytes(b'{"command":"artifacts","records_file":"rows.jsonl"}')
    records = Path("rows.jsonl")
    for number in (1, 2):
        row = {"artifact_type": "usn-record", "details": {"timestamp": "2024-05-01T10:00:00Z", "record_id": number}}
        records.write_text(json.dumps(row) + "\n", encoding="utf-8")
        assert main(["timeline", "--files", "files.json", "--docs", "docs.json", "--artifacts", "artifacts.json"]) == 0
        audit = json.loads(audit_path_for(Path("rapidtriage-timeline.json")).read_text(encoding="utf-8"))
        inputs = audit["provenance"]["input_files"]
        assert len(inputs) == 4
        assert inputs[-1]["path"] == str(records.resolve())
        assert inputs[-1]["sha256"] == hashlib.sha256(records.read_bytes()).hexdigest()
