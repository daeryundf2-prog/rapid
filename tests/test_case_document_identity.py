import json

import pytest

from rapidtriage.core.case_db import CaseDatabase, CaseDatabaseError


def test_casefold_and_literal_hits_survive_review_refresh(tmp_path):
    rows = []
    for name in ("list", "bill", "receipt"):
        file = tmp_path / f"{name}.txt"
        file.write_text("invoice Straße", encoding="utf-8")
        rows.append({"path": str(file), "kind": "txt"})
    docs = tmp_path / "docs.json"
    docs.write_text(json.dumps({"command": "docs", "candidates": rows}))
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
