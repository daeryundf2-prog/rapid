from rapidtriage.core.scan_identity import scan_identity


def test_metadata_and_digest_disagree():
    row = {"modified_epoch": 1, "size": 5}
    assert scan_identity(row, 5, 10**9, {}) == "unverified"
    assert scan_identity(row, 6, 10**9, {}) == "changed"
    assert scan_identity(row, 5, 2 * 10**9, {}) == "time-changed"
    row["hashes"] = {"sha256": "a" * 64}
    assert scan_identity(row, 5, 10**9, {"sha256": "b" * 64}) == "changed"
    assert scan_identity(row, 5, 10**9, {"sha256": "a" * 64}) == "matched"


def test_external_import_checks_recorded_digest_even_when_not_adding_hashes(tmp_path):
    import hashlib
    import json

    from rapidtriage.core.case_db import CaseDatabase

    file = tmp_path / "bill.txt"
    file.write_bytes(b"new")
    old_digest = hashlib.sha256(b"old").hexdigest()
    outputs = {}
    for key, fields in (("files", {"size": 3, "sha256": old_digest}), ("docs", {"kind": "txt"})):
        output = tmp_path / f"{key}.json"
        output.write_text(json.dumps({"command": key, "candidates": [{"path": str(file), **fields}]}), encoding="utf-8")
        outputs[key] = str(output)
    db = CaseDatabase(tmp_path / "case.db")
    db.import_run_output({"root": str(tmp_path), "outputs": outputs}, case_id="A", hash_files=False)
    with db.connect() as connection:
        assert connection.execute("SELECT hash_sha256 FROM file_record").fetchone()[0] == old_digest
        assert connection.execute("SELECT body FROM indexed_document").fetchone()[0] == ""
    assert db.search_case(case_id="A", sources=["documents"], keywords="new")["warnings"]


def _import(tmp_path, *, size):
    import json

    from rapidtriage.core.case_db import CaseDatabase

    file = tmp_path / "bill.txt"
    file.write_bytes(b"copied invoice")
    outputs = {}
    for key, fields in (("files", {"size": size, "modified_epoch": 1}), ("docs", {"kind": "txt"})):
        output = tmp_path / f"{key}.json"
        output.write_text(json.dumps({"command": key, "candidates": [{"path": str(file), **fields}]}), encoding="utf-8")
        outputs[key] = str(output)
    db = CaseDatabase(tmp_path / "case.db")
    result = db.import_run_output({"root": str(tmp_path), "outputs": outputs}, case_id="A")
    return file, result, db.search_case(case_id="A", sources=["documents"], keywords=["invoice"])["matches"]


def test_import_keeps_the_text_of_a_file_whose_time_alone_changed(tmp_path):
    file, result, matches = _import(tmp_path, size=14)
    assert len(matches) == 1
    assert result["time_changed_evidence"] == [str(file)]
    assert "changed_evidence" not in result


def test_import_withholds_the_text_of_a_file_whose_size_changed(tmp_path):
    file, result, matches = _import(tmp_path, size=3)
    assert matches == []
    assert result["changed_evidence"] == [str(file)]
