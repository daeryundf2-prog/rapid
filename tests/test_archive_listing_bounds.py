"""Synthetic archive pages preserve totals without a second archive-sized index."""

import contextlib
import tracemalloc
import zipfile
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core.archive_entry import list_archive_entries


def test_page_allocations_are_bounded_after_zip_metadata_is_loaded():
    # WHY: preload the ZIP central-directory objects to isolate the page builder's extra memory.
    repeated = zipfile.ZipInfo("folder/record.txt")
    infos = [repeated] * 50_000

    class LoadedArchive:
        def infolist(self):
            return infos

    @contextlib.contextmanager
    def open_loaded(_path):
        yield LoadedArchive()

    with (
        patch("rapidtriage.core.archive_entry.open_zip_archive", open_loaded),
        patch("rapidtriage.core.archive_entry.entry_kind", lambda *_a, **_kw: "document"),
    ):
        tracemalloc.start()
        try:
            page = list_archive_entries(Path("synthetic.zip"), offset=49_998, limit=1, kind="document")
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

    assert page["archive_total"] == page["total"] == 50_000
    assert page["kind_counts"] == {"document": 50_000}
    assert page["returned"] == 1 and page["has_next"] is True
    assert page["entries"][0]["name"] == "folder/record.txt"
    assert peak < 512 * 1024, f"one-row page allocated {peak:,} bytes after metadata load"


def test_large_metadata_is_refused_without_disabling_large_member_preview(tmp_path):
    import pytest

    from rapidtriage.core.archive_entry import (
        ArchiveEntryError,
        open_source,
        resolve_archive_entry,
    )

    many = tmp_path / "many.zip"
    with zipfile.ZipFile(many, "w") as archive:
        for i in range(128):
            archive.writestr(f"record-{i:03}.txt", b"")
    one = tmp_path / "one.zip"
    content = b"plain data\n" * 2048
    with zipfile.ZipFile(one, "w") as archive:
        archive.writestr("record.txt", content)

    with patch("rapidtriage.core.archive_entry.ARCHIVE_METADATA_MAX_BYTES", 2048):
        with pytest.raises(ArchiveEntryError) as error:
            list_archive_entries(many, offset=0, limit=1)
        assert error.value.status == 422
        assert list_archive_entries(one, offset=0, limit=1)["archive_total"] == 1
        entry = resolve_archive_entry(one, "record.txt")
        with open_source(entry) as stream:
            assert stream.read() == content


def test_normal_member_names_need_no_full_path_normalization():
    from rapidtriage.core.archive_entry import entry_kind

    sample = [f"deep/folder/record-{i}.PDF" for i in range(50)]
    # WHY: full path parsing stays out of the per-member loop that classifies every ZIP entry.
    with patch("rapidtriage.core.archive_entry.PurePosixPath", side_effect=AssertionError("full path parsing")):
        assert [entry_kind(name, is_directory=False) for name in sample] == ["document"] * len(sample)


def test_member_suffix_classification_matches_posix_rules_for_edge_cases():
    from pathlib import PurePosixPath

    from rapidtriage.core.archive_entry import (
        ENTRY_KIND_SUFFIXES,
        NESTED_ARCHIVE_SUFFIXES,
        entry_kind,
    )

    for name in (".txt", "..txt", "report.txt/.", "report.txt//", "report.txt/..", "file.", "", "x/.db", "book.tar.gz", "단계/보고서.PDF"):
        suffix = PurePosixPath(name).suffix.lower()
        expected = (
            "archive" if suffix in NESTED_ARCHIVE_SUFFIXES
            else next((kind for kind, suffixes in ENTRY_KIND_SUFFIXES.items() if suffix in suffixes), "other")
        )
        assert entry_kind(name, is_directory=False) == expected
