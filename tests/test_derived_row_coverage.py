import json

from rapidtriage.core.derived.engine import TriageInputs, run_derived


def _people(tmp_path, messages):
    source = tmp_path / "rows.jsonl"
    source.write_text("\n".join(
        json.dumps(dict(artifact_type="email-message", details=message)) if message else "{" for message in messages
    ) + "\n", encoding="utf-8")
    summary = run_derived(
        TriageInputs(tmp_path, analyses=[("a", "email", source, len(messages))]), tmp_path, source_label="synthetic"
    )
    return summary, [json.loads(line) for line in (tmp_path / "people.jsonl").read_text(encoding="utf-8").splitlines()]


def test_malformed_middle_row_does_not_hide_the_gap_or_renumber_survivors(tmp_path):
    summary, rows = _people(tmp_path, [{"to": "a@example.org"}, None, {"to": "b@example.org"}])
    assert summary["status"] == "partial"
    assert summary["coverage"]["sources"]["analysis:a"] == {"expected": 3, "reached": 3, "error": True}
    assert {row["normalized"] for row in rows} == {"a@example.org", "b@example.org"}
    assert {row["samples"][0]["record_index"] for row in rows} == {0, 2}


def test_cc_without_to_counts_once_and_names_the_recorded_column(tmp_path):
    summary, rows = _people(tmp_path, [{"cc": "a@example.org"}])
    assert summary["status"] == "completed"
    assert len(rows) == 1 and rows[0]["count"] == 1
    assert [sample["field"] for sample in rows[0]["samples"]] == ["cc"]


def test_missing_origin_does_not_move_the_destination():
    from rapidtriage.core.derived.map_urls import parse_map_url

    route = parse_map_url("https://www.google.com/maps/dir//B/@37,127,15z")
    assert (route["origin"], route["destination"]) == ("", "B")
