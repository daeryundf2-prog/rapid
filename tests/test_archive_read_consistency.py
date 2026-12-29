from pathlib import Path
from zipfile import ZipFile

import pytest

from rapidtriage.core.archive_entry import list_archive_entries
from rapidtriage.core.source_reader import SourceReadError, parse_archived_source_request, run_source_read, run_source_search


def test_listed_member_keeps_its_own_separator_and_index(tmp_path: Path) -> None:
    path = tmp_path / "both.zip"
    names = [r"day\memo.txt", "day/memo.txt"]
    with ZipFile(path, "w") as archive:
        for name, value in zip(names, ("MINT", "TAIL"), strict=True):
            archive.writestr(name, value)
    summary = {"source": {"analysis_root": str(tmp_path)}}
    for index, entry in enumerate(list_archive_entries(path, offset=0, limit=10)["entries"]):
        preview = run_source_read(summary, entry["path"])["preview"]
        assert preview["archive_entry_index"] == index
        assert preview["archive_entry_name"] == names[index]
        assert run_source_search(summary, entry["path"], ["MINT"])["summary"]["match_count"] == 1 - index
    with pytest.raises(SourceReadError):
        parse_archived_source_request(r"both.zip::day\..\memo.txt")


@pytest.mark.parametrize("encoding", ["cp949", "utf-8", "utf-8-sig", "utf-16", "utf-32", "utf-16-le"])
def test_member_search_reads_document_encodings(tmp_path: Path, encoding: str) -> None:
    text = "정산 MINT data"
    with ZipFile(tmp_path / "enc.zip", "w") as archive:
        archive.writestr("검토.txt", text.encode(encoding))
    summary = {"source": {"analysis_root": str(tmp_path)}}
    path = "enc.zip::검토.txt"
    assert run_source_read(summary, path)["preview"]["text"] == text
    hit = run_source_search(summary, path, ["정산"])
    assert hit["summary"]["match_count"] == 1
    assert not hit["truncated"]


def test_damaged_member_reports_incomplete_search(tmp_path: Path) -> None:
    with ZipFile(tmp_path / "enc.zip", "w") as archive:
        archive.writestr("broken.txt", b"MINT\xff")
    result = run_source_search({"source": {"analysis_root": str(tmp_path)}}, "enc.zip::broken.txt", ["MINT"])
    assert result["summary"]["match_count"] == 1
    assert result["truncated"] and result["summary"]["warning"]
