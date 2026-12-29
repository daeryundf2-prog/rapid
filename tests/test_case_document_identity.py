import json
from unittest import mock

import pytest

from rapidtriage.core.case_db import CaseDatabase, CaseDatabaseError
from rapidtriage.core.case_db.superseded import record_superseded_rows


def test_casefold_and_literal_hits_survive_review_refresh(tmp_path):
    rows = []
    for name in ("list", "bill", "receipt"):
        file = tmp_path / f"{name}.txt"
        file.write_text("invoice Straße", encoding="utf-8")
        rows.append({"path": str(file), "kind": "txt"})
    docs = tmp_path / "docs.json"
    docs.write_text(json.dumps({"command": "docs", "candidates": rows}), encoding="utf-8")
    db = CaseDatabase(tmp_path / "case.db")
    db.import_run_output({"root": str(tmp_path), "outputs": {"docs": str(docs)}}, case_id="A")
    query = dict(case_id="A", sources=["documents"], keywords=["STRASSE", "[invoice]"], limit=1, review_status="unreviewed")
    page = db.search_case(**query)
    hit = page["matches"][0]
    assert hit["matched_keywords"] == ["STRASSE"]
    db.mark_review(case_id="A", target_type=hit["target_type"], target_id=hit["target_id"], status="relevant")
    with pytest.raises(CaseDatabaseError, match="cursor"):
        db.search_case(**query, cursor=page["summary"]["next_cursor"])
    assert db.search_case(**query)["matches"][0]["target_id"] != hit["target_id"]


def _documents(tmp_path, *texts):
    rows = []
    for number, text in enumerate(texts):
        file = tmp_path / f"{number}.txt"
        file.write_text(text, encoding="utf-8")
        rows.append({"path": str(file), "kind": "txt"})
    docs = tmp_path / "docs.json"
    docs.write_text(json.dumps({"command": "docs", "candidates": rows}), encoding="utf-8")
    db = CaseDatabase(tmp_path / "case.db")
    db.import_run_output({"root": str(tmp_path), "outputs": {"docs": str(docs)}}, case_id="A")
    return db


def test_a_mark_between_pages_does_not_stop_an_unfiltered_search(tmp_path):
    db = _documents(tmp_path, "invoice one", "invoice two", "invoice three")
    query = dict(case_id="A", sources=["documents"], keywords=["invoice"], limit=1)
    page = db.search_case(**query)
    found = [page["matches"][0]["target_id"]]
    db.mark_review(case_id="A", target_type=page["matches"][0]["target_type"], target_id=found[0], status="relevant")
    while cursor := page["summary"].get("next_cursor"):
        page = db.search_case(**query, cursor=cursor)
        found += [match["target_id"] for match in page["matches"]]
    assert len(found) == len(set(found)) == 3


def test_letter_pairs_like_ss_use_the_index_and_still_find_the_single_letter(tmp_path, monkeypatch):
    from rapidtriage.core.case_db.search import documents

    db = _documents(tmp_path, "the first office password", "Hauptstraße 7", "nothing here")
    monkeypatch.setattr(documents, "_document_substring_matches", lambda *args, **kwargs: pytest.fail("scanned every document"))
    for keyword, expected in (("password", 1), ("office", 1), ("FIRST", 1), ("strasse", 1), ("STRAßE", 1), ("passport", 0)):
        assert len(db.search_case(case_id="A", sources=["documents"], keywords=[keyword])["matches"]) == expected, keyword


def test_case_id_differing_only_in_letter_case_is_refused(tmp_path):
    db = CaseDatabase(tmp_path / "case.db")
    db.create_case(case_id="Case-1")
    for typed in ("case-1", "CASE-1"):
        with pytest.raises(CaseDatabaseError, match="Case-1"):
            db.create_case(case_id=typed)
    department = "Digital-Forensics-Department-Seoul-Central-"
    prefixes = {db.create_case(case_id=department + name).citation_prefix for name in "AB"}
    assert len(prefixes) == 2


def test_date_only_events_and_letter_case_names_keep_the_whole_row_index(tmp_path):
    from rapidtriage.core.case_db.run_search_rows import event_row_index, file_row_index

    names = ["Report.txt", "report.txt"]
    event = {
        "timestamp": "2026-01-03T00:00:00Z", "event_type": "account", "path": "/etc/shadow", "source": "artifacts",
        "details": {"time_precision": "date", "password_last_changed_on": "2026-01-03"},
    }
    payloads = {
        "files": {"candidates": [{"path": "a.txt", "category": "documents"}], "inventory": [{"path": name} for name in names]},
        "timeline": {"events": [event]},
    }
    outputs = {}
    for name, payload in payloads.items():
        output = tmp_path / f"{name}.json"
        output.write_text(json.dumps({"command": name, **payload}), encoding="utf-8")
        outputs[name] = str(output)
    db = CaseDatabase(tmp_path / "case.db")
    result = db.import_run_output({"root": str(tmp_path), "outputs": outputs}, case_id="A")
    assert "search_index_error" not in result
    for _ in range(2):
        with db.connect() as connection:
            source = connection.execute("SELECT id FROM evidence_source").fetchone()[0]
            for index, word in ((event_row_index(source), "password_last_changed_on"), (file_row_index(source), "documents")):
                assert connection.execute(f"SELECT count(*) FROM {index} WHERE {index} MATCH ?", (f'"{word}"',)).fetchone()[0] == 1
        assert db.rebuild_search_indexes("A")["status"] == "rebuilt"


def test_uncased_document_terms_do_not_build_the_unicode_case_table(tmp_path, monkeypatch):
    from rapidtriage.core.case_db.search import documents

    db = _documents(tmp_path, "근로계약서 검토완료", "운송 명세")
    for name in ("_expanding_characters", "_expanding_letters"):
        monkeypatch.setattr(documents, name, lambda: pytest.fail("unexpected case table"))
    with db.connect() as connection:
        for term in ("계약", "검토완료"):
            assert len(documents.search_indexed_documents(connection, "A", [term], 100)) == 1


def test_mixed_casefold_scripts_keep_expanding_letters():
    from rapidtriage.core.case_db.search.documents import index_spellings

    assert "Ꭰß" in index_spellings("ᎠSS")


@pytest.mark.parametrize("zone", ["UTC", "local-unknown"])
def test_old_sort_instant_does_not_change_the_recorded_day(tmp_path, zone):
    from rapidtriage.core.case_export import build_case_uco_document

    timestamp = "2024-02-29T15:00:00+00:00"
    event = {
        "timestamp": timestamp, "event_type": "file-accessed", "path": "memo.txt", "source": "files",
        "timestamp_kind": "accessed", "timezone": zone, "summary": "파일 accessed (날짜만 기록됨): memo.txt",
        "details": {"time_precision": "date"},
    }
    files = {"candidates": [{"path": "memo.txt", "time_origin": "listing", "fs_accessed_at": "2024-03-01"}]}
    outputs = {}
    for name, payload in (("files", files), ("timeline", {"events": [event]})):
        output = tmp_path / f"{name}.json"
        output.write_text(json.dumps({"command": name, **payload}), encoding="utf-8")
        outputs[name] = str(output)
    db = CaseDatabase(tmp_path / "case.db")
    db.import_run_output({"root": str(tmp_path), "outputs": outputs}, case_id="A")
    with db.connect() as connection:
        assert connection.execute("SELECT timestamp FROM event").fetchone()[0] == "2024-03-01"
        connection.execute("UPDATE event SET timestamp = ?", (timestamp,))
        node = next(n for n in build_case_uco_document(connection, "A")["@graph"] if "rapidtriage:eventId" in n)
        assert node["rapidtriage:startDate"]["@value"] == "2024-03-01"
        assert node["rapidtriage:timezone"] == zone
        assert node["rapidtriage:timestampKind"] == "accessed"
        assert node["rapidtriage:timeZoneStatus"] != "utc-instant"
        connection.execute("UPDATE event SET file_record_id = NULL")
        node = next(n for n in build_case_uco_document(connection, "A")["@graph"] if "rapidtriage:eventId" in n)
        assert "rapidtriage:startDate" not in node
        assert node["rapidtriage:timePrecision"] == "date"
        assert node["uco-action:startTime"]["@value"] == timestamp


def test_a_recorded_day_stored_as_an_instant_is_the_same_event_after_a_resume(tmp_path):
    outputs = {}
    days = {"a.txt": "2024-03-01", "b.txt": "2024-03-02"}
    files = {"candidates": [{"path": name, "time_origin": "listing", "fs_accessed_at": day} for name, day in days.items()]}
    events = [
        {
            "timestamp": f"{day}T00:00:00+00:00", "event_type": "file-accessed", "path": name, "source": "files", "timestamp_kind": "accessed",
            "timezone": "UTC", "summary": f"파일 accessed (날짜만 기록됨): {name}", "details": {"time_precision": "date"},
        }
        for name, day in days.items()
    ]
    for name, payload in (("files", files), ("timeline", {"events": events})):
        output = tmp_path / f"{name}.json"
        output.write_text(json.dumps({"command": name, **payload}), encoding="utf-8")
        outputs[name] = str(output)
    db = CaseDatabase(tmp_path / "case.db")
    for _ in range(2):
        db.import_run_output({"root": str(tmp_path), "outputs": outputs}, case_id="A")
    with db.connect() as connection:
        connection.execute("UPDATE event SET timestamp = '2024-02-29T15:00:00+00:00' WHERE id = 1")
        connection.execute("UPDATE event SET timestamp = '2024-02-27T15:00:00+00:00', file_record_id = NULL WHERE id = 2")
        with mock.patch("rapidtriage.core.case_db.superseded.why_not_same", return_value=""):
            record_superseded_rows(connection, "A", 2)
        # WHY: evidence: the second instant states another day than its file, so it stays beside the new row.
        assert [row[0] for row in connection.execute("SELECT row_id FROM superseded_row WHERE target_type = 'event'")] == [1]
