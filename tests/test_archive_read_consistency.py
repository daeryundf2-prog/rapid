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
