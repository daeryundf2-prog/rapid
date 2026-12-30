"""The words a run looks for, when the examiner changed those of its mode."""

from __future__ import annotations

import json
import unicodedata
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.case_workspace import build_processing_snapshot
from rapidtriage.cli import main
from rapidtriage.core import run as run_module
from rapidtriage.core.docs import run_docs_search
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.jobs.records import RunRequest
from rapidtriage.core.report_sections import settings_facts
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.own_keywords import MAX_KEYWORDS, own_keywords
from rapidtriage.core.run.profiles import RUN_PROFILES, RunModeError
from rapidtriage.core.run.stage_reuse import run_stage_reuse_bindings
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "t" * 32
USUAL = RUN_PROFILES["fraud"].keywords


def _run(tmp_path: Path, name: str, **options: object) -> dict:
    root = tmp_path / "evidence"
    if not root.exists():
        root.mkdir()
        (root / "a.txt").write_text("비자금 장부를 옮긴다", encoding="utf-8")
        (root / "b.txt").write_text("invoice 2025-01", encoding="utf-8")
    return run_triage_mode(root, mode="fraud", output_dir=tmp_path / name, **options)


def _hits(tmp_path: Path, name: str) -> dict[str, list[str]]:
    docs = json.loads((tmp_path / name / "rapidtriage-docs.json").read_text(encoding="utf-8"))
    return {Path(row["path"]).name: row["matched_keywords"] for row in docs["results"]}


def test_own_words_replace_those_of_the_mode_and_stay_in_the_record_and_the_report(tmp_path: Path) -> None:
    summary = _run(tmp_path, "own", keywords=["비자금", "  비자금 ", "Invoice"])
    assert _hits(tmp_path, "own") == {"a.txt": ["비자금"], "b.txt": ["invoice"]}
    assert summary["profile"]["keywords"] == summary["safety"]["keywords"] == ["비자금", "Invoice"]
    audit = json.loads((tmp_path / "own" / "rapidtriage-run-audit.json").read_text(encoding="utf-8"))
    assert audit["provenance"]["options"]["keywords"] == ["비자금", "Invoice"]
    facts = dict(fact[:2] for fact in settings_facts(summary))
    assert (facts["검색어"], facts["기본 검색어에 더한 말"]) == ("비자금, Invoice", "비자금")
    assert "payment" in facts["기본 검색어에서 뺀 말"] and "invoice" not in facts["기본 검색어에서 뺀 말"]
    assert "비자금, Invoice" in (tmp_path / "own" / "rapidtriage-run-report.md").read_text(encoding="utf-8")


def test_unchanged_words_leave_no_trace(tmp_path: Path) -> None:
    usual = _run(tmp_path, "usual")
    same = _run(tmp_path, "same", keywords=[word.upper() for word in reversed(USUAL)])
    assert "keywords" not in same["safety"]
    assert same["profile"] == usual["profile"]
    assert _hits(tmp_path, "same") == _hits(tmp_path, "usual") == {"b.txt": ["invoice"]}
    assert "기본 검색어에 더한 말" not in dict(fact[:2] for fact in settings_facts(same))


def test_a_run_without_words_finds_none(tmp_path: Path) -> None:
    summary = _run(tmp_path, "none", keywords=[])
    assert (_hits(tmp_path, "none"), summary["profile"]["keywords"]) == ({}, [])


def test_a_resumed_run_with_other_words_searches_again_and_the_same_ones_do_not(tmp_path: Path) -> None:
    _run(tmp_path, "run", keywords=["비자금"])
    again = _run(tmp_path, "run", keywords=["비자금"], resume=True, overwrite=True)
    assert "docs" in again["safety"]["reused_outputs"]
    other = _run(tmp_path, "run", keywords=["장부"], resume=True, overwrite=True)
    assert "docs" not in other["safety"]["reused_outputs"]
    assert "files" in other["safety"]["reused_outputs"]
    assert _hits(tmp_path, "run") == {"a.txt": ["장부"]}


def test_other_words_change_the_keys_of_every_stage_with_hits_and_the_usual_ones_none() -> None:
    def keys(**own: object) -> dict[str, object]:
        return run_stage_reuse_bindings(
            evidence_identity={"source_path": "e"}, input_fingerprint="f", mode="fraud", input_kind="folder", artifact_kinds=["email"],
            max_file_count=0, rule_set=None, collector_options=None, known_good={}, extract={}, **own,
        )

    usual, other = keys(), keys(keywords=("비자금",))
    assert keys(keywords=None) == usual
    assert {stage for stage in usual if usual[stage] != other[stage]} == {"manifest", "docs", "docs-extract", "timeline", "indicators"}


def test_a_phrase_is_found_across_the_end_of_a_line(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    root.mkdir()
    (root / "a.txt").write_text("이 사건의 이면\n  계약은", encoding="utf-8")
    (root / "b.txt").write_text("이면지에 쓴 계약", encoding="utf-8")
    docs = run_docs_search(root, ["이면 계약"])
    assert [(Path(row["path"]).name, "이면 계약" in row["preview"]) for row in docs["results"]] == [("a.txt", True)]


def test_an_imported_run_keeps_its_words(tmp_path: Path) -> None:
    summary = _run(tmp_path, "own", keywords=["비자금", "Kim, Lee"])
    assert dict(fact[:2] for fact in settings_facts(summary))["검색어"] == '비자금, "Kim, Lee"'
    store = RunJobStore()
    assert store.import_completed_run(tmp_path / "own").request.keywords == ("비자금", "Kim, Lee")
    store._executor.shutdown()
    schema = json.loads((Path(run_module.__file__).parents[2] / "schemas" / "run-summary.schema.json").read_text(encoding="utf-8"))
    assert set(summary["safety"]) <= set(schema["properties"]["safety"]["properties"])


def test_composed_and_decomposed_hangul_are_one_word() -> None:
    assert own_keywords("fraud", ["비자금", unicodedata.normalize("NFD", "비자금")]) == ("비자금",)


def test_limits_are_told_in_korean() -> None:
    with pytest.raises(RunModeError, match="200개까지"):
        own_keywords("fraud", [f"말{at}" for at in range(MAX_KEYWORDS + 1)])
    with pytest.raises(RunModeError, match="100자까지"):
        own_keywords("fraud", ["가" * 101])


def test_the_request_keeps_the_words_and_an_old_one_has_none() -> None:
    request = RunRequest(root="C:/e", mode="fraud", keywords=("비자금",))
    assert RunRequest.from_dict(json.loads(json.dumps(request.to_dict()))).keywords == ("비자금",)
    assert "keywords" not in RunRequest(root="C:/e", mode="fraud").to_dict()
    assert RunRequest.from_dict({"root": "C:/e", "mode": "fraud"}).keywords is None


def test_the_console_reads_the_words_of_a_mode_and_sends_its_own(tmp_path: Path) -> None:
    (tmp_path / "evidence").mkdir()
    (tmp_path / "evidence" / "a.txt").write_text("이면계약", encoding="utf-8")
    store = RunJobStore()
    with TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN}) as client:
        assert client.get("/api/run-plan/preview", params={"mode": "fraud"}).json()["keywords"] == list(USUAL)
        body = {"root": str(tmp_path / "evidence"), "mode": "fraud", "output_dir": str(tmp_path / "run"), "wait": True}
        assert client.post("/api/runs", json={**body, "keywords": ["가" * 101]}).status_code == 400
        created = client.post("/api/runs", json={**body, "keywords": ["이면계약"]})
        assert created.status_code == 202, created.text
        assert _hits(tmp_path, "run") == {"a.txt": ["이면계약"]}
        dashboard = client.get(f"/api/runs/{created.json()['run_id']}/dashboard").json()
        assert dashboard["profile"]["keywords"] == ["이면계약"]
        assert dashboard["profile"]["phrase_documents"] == {}
        (tmp_path / "evidence" / "a.txt").write_text("이면\n계약", encoding="utf-8")
        phrase = client.post("/api/runs", json={**body, "output_dir": str(tmp_path / "two"), "keywords": ["이면 계약"]})
        dashboard = client.get(f"/api/runs/{phrase.json()['run_id']}/dashboard").json()
        assert dashboard["profile"]["phrase_documents"] == {"이면 계약": 1}
    store._executor.shutdown()


def test_the_record_that_a_run_starts_with_has_its_words() -> None:
    def words(**own: object) -> object:
        request = RunRequest(root="C:/e", mode="fraud", **own)
        return build_processing_snapshot(run_request=request, case=None, evidence=None, origin="run-request")["profile"]["keywords"]

    assert (words(), words(keywords=("비자금",)), words(keywords=())) == (list(USUAL), ["비자금"], [])


def test_the_command_line_takes_words_and_replays_them(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    root.mkdir()
    (root / "a.txt").write_text("비자금", encoding="utf-8")
    assert main(["run", str(root), "--mode", "fraud", "--output-dir", str(tmp_path / "one"), "--keyword", "비자금"]) == 0
    assert main(["run", str(root), "--replay-audit", str(tmp_path / "one" / "rapidtriage-run-audit.json"), "--output-dir", str(tmp_path / "two")]) == 0
    assert _hits(tmp_path, "two") == {"a.txt": ["비자금"]}
