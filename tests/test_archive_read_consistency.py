from pathlib import Path
from urllib.parse import unquote
from zipfile import ZipFile

from rapidtriage.api.app.archive_entries import archive_entry_response
from rapidtriage.core.archive_entry import (
    list_archive_entries,
    open_source,
    resolve_archive_entry,
)
from rapidtriage.core.source_reader import (
    parse_archived_source_request,
)


def test_download_uses_listed_name_and_original_bytes(tmp_path: Path) -> None:
    path = tmp_path / "legacy.zip"
    stored = "보고서/정산.txt".encode("cp949")
    with ZipFile(path, "w") as archive:
        archive.writestr("Q" * len(stored), b"MINT")
    path.write_bytes(path.read_bytes().replace(b"Q" * len(stored), stored))
    [item] = list_archive_entries(path, offset=0, limit=1)["entries"]
    entry = resolve_archive_entry(path, item["name"])
    response = archive_entry_response(entry, None)
    assert unquote(response.headers["content-disposition"]).endswith("''정산.txt")
    with open_source(entry) as stream:
        assert stream.read() == b"MINT"


def test_member_name_can_contain_the_locator_separator(tmp_path: Path) -> None:
    path = tmp_path / "literal.zip"
    with ZipFile(path, "w") as archive:
        archive.writestr("day/12::34.txt", "MINT")
    [item] = list_archive_entries(path, offset=0, limit=1)["entries"]
    assert item["openable"]
    request = parse_archived_source_request(item["path"])
    with open_source(resolve_archive_entry(path, request["entry_name"])) as stream:
        assert stream.read() == b"MINT"
