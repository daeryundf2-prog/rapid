import zipfile

from rapidtriage.core.case import create_or_update_case_payload
from rapidtriage.core.docs import run_docs_search, write_result


def test_mixed_archive_and_plain_bookmarks(tmp_path):
    with zipfile.ZipFile(tmp_path / "items.zip", "w") as archive:
        for directory in ("first", "second"):
            archive.writestr(f"{directory}/order.txt", "invoice")
    (tmp_path / "order.txt").write_text("invoice", encoding="utf-8")
    docs = tmp_path / "docs.json"
    result = run_docs_search(tmp_path, ["invoice"])
    write_result(result, docs)
    assert len(result["results"]) == 3
    for index in range(3):
        case = create_or_update_case_payload(
            tmp_path / "case.json", source_path=docs, source_pointer=f"/results/{index}", include_in_report=True
        )
        assert case["bookmarks"][0]["review"]["include_in_report"]
