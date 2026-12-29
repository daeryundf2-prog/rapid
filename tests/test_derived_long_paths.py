from rapidtriage.api.app.derived import build_table_index, page_rows, parse_query
from rapidtriage.core.derived.engine import TriageInputs, run_derived


def test_path_group_and_lookup_use_tail(tmp_path):
    prefix = "C:/" + "projects/" * 240
    files = {"candidates": [{"path": prefix + name} for name in ("invoice.txt", "notes.txt")]}
    run_derived(TriageInputs(tmp_path, files_payload=files), tmp_path, source_label="synthetic")
    index = build_table_index((), tmp_path / "paths.jsonl")
    assert len(index.normalized) == 2
    assert page_rows(index, parse_query("invoice", None, None, None, None), analysis_id="a")[1] == 1
