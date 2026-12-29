import json
import zipfile

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.run_locator import RunLocatorIndex
from rapidtriage.core.docs import run_docs_search
from rapidtriage.core.files import run_files_scan


def save(path, payload):
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def imported(root, **payloads):
    outputs = {
        key: str(save(root / f"rapidtriage-{key}.json", payload))
        for key, payload in payloads.items()
    }
    db = CaseDatabase(root / "case.db")
    db.import_run_output({"root": str(root), "outputs": outputs}, case_id="A")
    return db, outputs


def test_inventory_paths_round_trip(tmp_path):
    inventory = [
        {"path": name, "size": i}
        for i, name in enumerate(["Memo.txt", "memo.txt", "other.txt"], 1)
    ]
    db, outputs = imported(
        tmp_path, files={"command": "files", "candidates": [], "inventory": inventory}
    )
    with db.connect() as conn:
        index = RunLocatorIndex(conn, "A", outputs)
        for i in range(3):
            pointer = f"/inventory/{i}"
            assert index.resolve("files", pointer) == ("file_record", str(i + 1))
            assert index.locate("file_record", str(i + 1))["locator"] == pointer


def test_archive_member_case(tmp_path):
    with zipfile.ZipFile(tmp_path / "box.zip", "w") as archive:
        archive.writestr("Memo.txt", "FIRST invoice")
        archive.writestr("memo.txt", "SECOND invoice")
    docs = run_docs_search(tmp_path, ["invoice"])
    db, outputs = imported(tmp_path, files=run_files_scan(tmp_path), docs=docs)
    with db.connect() as conn:
        index = RunLocatorIndex(conn, "A", outputs)
        rows = conn.execute(
            "SELECT id, path FROM file_record WHERE path LIKE '%::%'"
        ).fetchall()
        assert len(rows) == 2
        for key, path in rows:
            pointer = index.locate("file_record", str(key))["locator"]
            assert docs["candidates"][int(pointer.rsplit("/", 1)[1])]["path"] == path
