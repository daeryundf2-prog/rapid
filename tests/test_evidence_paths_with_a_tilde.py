"""A "~" in a path of the evidence is never the home folder of the examiner; in a path the examiner types it is."""

from __future__ import annotations

import json
import ntpath
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from rapidtriage.api.app.helpers import resolve_allowed_source_file
from rapidtriage.cli.helpers import typed_evidence_path
from rapidtriage.core.case_db.helpers import hash_existing_file, path_size
from rapidtriage.core.extract import resolve_source_path
from rapidtriage.core.source_file_info import NOT_RECORDED, UNREADABLE
from rapidtriage.core.source_paths import (
    candidate_source_paths,
    resolve_source_path_in_roots,
)
from rapidtriage.core.source_reader import SourceReadError, run_source_read
from tests.test_export_formats_agree import put_in_report
from tests.test_selection_export import Run, add_files, record
from tests.test_whole_export_formats import whole_export, whole_rows

KEY, LOCK = "~/.ssh/id_rsa", "~$보고서.docx"


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Run]:
    """A run whose evidence folder is the home of the examiner, so only the spelling keeps the two apart."""
    made = Run(tmp_path.resolve())
    (made.root / ".ssh").mkdir()
    (made.root / ".ssh" / "id_rsa").write_bytes(b"key of the examiner")
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(made.root))
    add_files(made, {}, [{"artifact_type": "x", "path": path, "details": {"name": "n"}} for path in (KEY, LOCK)])
    with made.client:
        yield made


@pytest.fixture
def on_windows(run: Run, monkeypatch: pytest.MonkeyPatch) -> Run:
    """Let Python find a home folder as it does on Windows, where "~name" is always the folder beside the own home."""
    monkeypatch.setenv("USERPROFILE", r"C:\Users\kim")
    monkeypatch.setenv("USERNAME", "kim")
    monkeypatch.setattr(os.path, "expanduser", ntpath.expanduser)
    monkeypatch.setattr(Path, "expanduser", lambda path: type(path)(ntpath.expanduser(str(path))))
    assert str(Path(LOCK).expanduser()) == r"C:\Users\$보고서.docx"
    return run


def places(run: Run) -> dict[str, int]:
    return {KEY: len(run.records) - 2, LOCK: len(run.records) - 1}


def check_refusals(run: Run, path: str) -> None:
    put_in_report(run, ("artifacts-registry", f"/artifacts/{places(run)[path]}"))
    for name in ("case-report", "reviewer-bundle"):
        answer = run.client.post(f"/api/runs/{run.run_id}/{name}", json={})
        assert answer.status_code == 409, answer.text
        said = answer.json()["detail"].replace("\\", "/")
        assert path in said and "C:/Users" not in said and run.root.as_posix() not in said


@pytest.mark.parametrize("path", [KEY, LOCK])
def test_a_report_names_the_path_as_recorded(run: Run, path: str) -> None:
    check_refusals(run, path)


@pytest.mark.parametrize("path", [KEY, LOCK])
def test_a_report_names_the_path_as_recorded_on_windows(on_windows: Run, path: str) -> None:
    check_refusals(on_windows, path)


def test_exports_keep_the_rows_and_copy_nothing_from_the_home_of_the_examiner(run: Run) -> None:
    rows = whole_rows(whole_export(run, "json")[1], "json")[-2:]
    assert [row["원본 크기(byte)"] for row in rows] == [NOT_RECORDED] * 2
    selected = [record(index) for index in places(run).values()]
    assert [row["내보낼 때 계산한 SHA-256"] for row in run.table(selected, include_files=True)] == [UNREADABLE] * 2
    assert run.export(selected, include_files=True)["file_count"] == 0


def test_previews_and_the_extraction_of_a_row_do_not_open_it(run: Run) -> None:
    for route in ("source-preview", "source-metadata"):
        assert run.client.get(f"/api/runs/{run.run_id}/{route}", params={"path": KEY}).status_code in (403, 404)
    answer = run.client.post(f"/api/runs/{run.run_id}/extract", json={"rows": [{"path": KEY}]})
    assert answer.status_code == 403, answer.text
    assert resolve_allowed_source_file(run.store, run.run_id, str(run.root / ".ssh" / "id_rsa")).is_file()


def test_lookups_of_recorded_paths_keep_the_tilde(run: Run) -> None:
    key = run.root / ".ssh" / "id_rsa"
    assert key not in candidate_source_paths(KEY, [run.root])
    assert resolve_source_path_in_roots(KEY, [run.root]) == run.root / "~" / ".ssh" / "id_rsa"
    assert resolve_source_path(KEY, None, run.root) == run.root / "~" / ".ssh" / "id_rsa"
    assert (hash_existing_file(KEY), path_size(KEY)) == ({}, None)


def test_a_home_folder_kept_in_the_evidence_as_a_tilde_is_found(run: Run) -> None:
    kept = run.root / "~" / ".ssh" / "id_rsa"
    kept.parent.mkdir(parents=True)
    kept.write_bytes(b"of the evidence")
    assert resolve_allowed_source_file(run.store, run.run_id, KEY) == kept


def test_the_examiner_can_type_the_own_home(run: Run) -> None:
    summary = json.loads((run.output / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
    assert run_source_read(summary, typed_evidence_path(KEY))["path"] == str(run.root / ".ssh" / "id_rsa")
    with pytest.raises(SourceReadError):
        run_source_read(summary, KEY)
    assert typed_evidence_path(LOCK) == LOCK
