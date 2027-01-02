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
