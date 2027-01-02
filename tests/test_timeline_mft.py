import struct
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem.mft_attributes import (
    parse_file_name_attribute,
    parse_standard_information,
)
from rapidtriage.core.filetime import event_timestamp_utc_ticks
from rapidtriage.core.timeline import TimelineBuilder, TimelineStats, event_utc_ticks
from rapidtriage.core.timeline.artifact_events import iter_artifact_events
from rapidtriage.core.timeline.file_events import ListedMftRecords, iter_file_events

SECOND = "2024-05-01T01:02:03"
BASE = event_timestamp_utc_ticks(SECOND + "Z")[0]


def events(trusted: bool) -> list[dict[str, object]]:
    files = {"root": "volume", "candidates": [{
        "path": "삭제/한글.txt", "recovery": {"mft_ref": 42}, "is_deleted": True,
        "fs_created_at": SECOND + ".0000001Z", "fs_modified_at": SECOND + ".0000007Z",
    }]}
    attrs = [
        {"standard_information": parse_standard_information(struct.pack("<4Q", *(BASE + tick for tick in (1, 7, 16, 28))) + bytes(40))},
        {"file_name": parse_file_name_attribute(bytes(8) + struct.pack("<4Q", *(BASE + tick for tick in (32, 45, 58, 69))) + bytes(26))},
    ]
    details = {"record_number": "42", "record_number_trusted": trusted, "attributes": attrs}
    row = {"artifact_type": "mft-record", "path": str(Path("volume") / "$MFT"), "details": details}
    listed = ListedMftRecords()
    builder = TimelineBuilder(TimelineStats())
    builder.extend(iter_file_events(files, Path("files.json"), mft_records=listed))
    builder.extend(iter_artifact_events({"artifacts": [row]}, Path("ntfs.json"), mft_records=listed))
    return builder.events()


def test_mft_times_link_by_the_recorded_tick() -> None:
    rows = events(True)
    assert [(event_utc_ticks(row) - BASE, row.get("labels", [row["timestamp_kind"]])) for row in rows] == [
        (1, ["created", "si-created"]), (7, ["modified", "si-modified"]), (16, ["si-mft-modified"]), (28, ["si-accessed"]),
        (32, ["fn-created"]), (45, ["fn-modified"]), (58, ["fn-mft-modified"]), (69, ["fn-accessed"]),
    ]


def test_untrusted_record_number_cannot_attach_an_mft_row_to_a_file() -> None:
    rows = events(False)
    assert all("also_in" not in row["details"] for row in rows if row["source"] == "files")
    assert [row["timestamp_kind"] for row in rows if row["source"] == "artifacts"][:2] == ["si-created", "si-modified"]
