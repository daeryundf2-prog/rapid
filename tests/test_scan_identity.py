from rapidtriage.core.scan_identity import scan_identity


def test_metadata_and_digest_disagree():
    row = {"modified_epoch": 1, "size": 5}
    assert scan_identity(row, 5, 10**9, {}) == "unverified"
    assert scan_identity(row, 6, 10**9, {}) == "changed"
    assert scan_identity(row, 5, 2 * 10**9, {}) == "changed"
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
        output.write_text(json.dumps({"command": key, "candidates": [{"path": str(file), **fields}]}))
        outputs[key] = str(output)
    db = CaseDatabase(tmp_path / "case.db")
    db.import_run_output({"root": str(tmp_path), "outputs": outputs}, case_id="A", hash_files=False)
    with db.connect() as connection:
        assert connection.execute("SELECT hash_sha256 FROM file_record").fetchone()[0] == old_digest
        assert connection.execute("SELECT body FROM indexed_document").fetchone()[0] == ""
    assert db.search_case(case_id="A", sources=["documents"], keywords="new")["warnings"]
