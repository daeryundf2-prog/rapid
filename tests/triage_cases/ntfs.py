"""Fixtures of ``rapidtriage.core.triage_rules.ntfs`` (see ``tests.triage_cases``).

MFT / USN rows are ``ntfs-meta`` analysis rows shaped like ``parse_mft_file`` /
``parse_usn_file`` output; ADS / Zone.Identifier / Recycle Bin rows are
``windows-filesystem`` artifact rows.
"""

from __future__ import annotations


def mft(entry: int, path: str, *, in_use: bool = True, directory: bool = False, **times: str) -> dict[str, object]:
    """An ``ntfs-meta`` MFT row; ``times`` = ``si_*`` / ``fn_*`` fields."""
    name = path.rsplit("\\", 1)[-1]
    return {
        "analysis": "ntfs-meta",
        "row": {
            "artifact_type": "ntfs-meta-row",
            "path": path,
            "details": {
                "source": "mft",
                "entry_number": entry,
                "sequence_number": 3,
                "in_use": in_use,
                "directory": directory,
                "name": name,
                "path": path,
                "parent_path": path.rsplit("\\", 1)[0] or "\\",
                **times,
            },
        },
    }


def usn(entry: int, path: str, reasons: list[str], timestamp: str, usn_number: int = 1000, **details: object) -> dict[str, object]:
    """An ``ntfs-meta`` USN row."""
    return {
        "analysis": "ntfs-meta",
        "row": {
            "artifact_type": "ntfs-meta-row",
            "path": path,
            "details": {
                "source": "usn",
                "usn": usn_number,
                "reason": "|".join(reasons),
                "reason_flags": reasons,
                "file_name": path.rsplit("\\", 1)[-1],
                "timestamp": timestamp,
                "entry_number": entry,
                "path": path,
                **details,
            },
        },
    }


def fs_row(artifact_type: str, path: str, **details: object) -> dict[str, object]:
    return {"kind": "windows-filesystem", "row": {"artifact_type": artifact_type, "path": path, "details": {"source_path": path, **details}}}


DOC = r"\Users\analyst\Documents\quarterly-plan.docx"
TOOL = r"\Users\analyst\AppData\Local\Temp\svc-helper.exe"


def burst(start_second: int, step_seconds: int, count: int, reasons: list[str]) -> list[dict[str, object]]:
    """``count`` USN rows ``step_seconds`` apart from 10:00:00 + ``start_second``."""
    rows = []
    for index in range(count):
        total = start_second + index * step_seconds
        stamp = f"2024-05-01T{10 + total // 3600:02d}:{total // 60 % 60:02d}:{total % 60:02d}.1000000Z"
        rows.append(usn(5000 + index, rf"\Users\analyst\Documents\file-{index:03d}.xlsx.locked", reasons, stamp, 9000 + index))
    return rows


def stomped(entry: int, path: str, *, changed: str, si: str, entry_modified: str) -> list[dict[str, object]]:
    """A file made on 2024-05-01 whose attributes were changed on their own at ``changed``; ``si`` = its $SI times now."""
    made = "2024-05-01T10:15:30.1234567Z"
    return [
        mft(entry, path, si_created_at=si, si_modified_at=si, si_accessed_at=si, si_mft_modified_at=entry_modified, fn_created_at=made, fn_modified_at=made),
        usn(entry, path, ["FILE_CREATE", "DATA_EXTEND", "CLOSE"], made, 1, sequence_number=3),
        usn(entry, path, ["BASIC_INFO_CHANGE", "CLOSE"], changed, 2, sequence_number=3),
    ]


CASES = {
    "ntfs.si_before_fn": {
        # WHY: Published timestamp experiment (Palmbach/Breitinger, DFRWS EU 2020, tables 3 and 5): the file is made and written, a day later
        # a tool sets all four $SI times; the journal dates that change with BASIC_INFO_CHANGE. SetFileTime sets three of them, and the
        # last file got the times of another file, without whole seconds.
        "positive": {
            "rows": [
                *stomped(1201, TOOL, changed="2024-05-02T14:58:23.4000000Z", si="2019-03-01T09:00:00.0000000Z", entry_modified="2019-03-01T09:00:00.0000000Z"),
                *stomped(1202, TOOL, changed="2024-05-03T14:58:23.4000000Z", si="2019-03-01T09:00:00.0000000Z", entry_modified="2024-05-03T14:58:23.4000000Z"),
                *stomped(1203, TOOL, changed="2024-05-04T14:58:23.4000000Z", si="2021-04-01T09:22:28.7654321Z", entry_modified="2024-05-04T14:58:23.4000000Z"),
            ],
            "flagged": [0, 3, 6],
        },
        # WHY: Published evidence (CFReDS data leakage image): 61,856 of 78,080 records have $SI Created before $FN Created without any
        # manipulation. In order: Windows setup (its creation is not in the journal); an installer that sets the times before it closes the
        # new file; an ordinary file whose hidden bit was changed; a copy that keeps its modified time; a file in a record whose journal
        # rows belong to the file before it.
        "negative": {
            "rows": [
                mft(1210, DOC, si_created_at="2009-07-14T04:54:24.5457210Z", si_modified_at="2009-07-14T04:54:24.5457210Z", fn_created_at="2015-03-25T11:09:21.2454270Z"),
                mft(1211, TOOL, si_created_at="2014-07-31T16:15:54.0000000Z", si_modified_at="2014-07-31T16:15:54.0000000Z", fn_created_at="2015-03-23T20:00:40.4368690Z"),
                usn(1211, TOOL, ["FILE_CREATE", "DATA_EXTEND"], "2015-03-23T20:00:40.4368690Z", 1, sequence_number=3),
                usn(1211, TOOL, ["FILE_CREATE", "DATA_EXTEND", "BASIC_INFO_CHANGE", "CLOSE"], "2015-03-23T20:00:40.4368690Z", 2, sequence_number=3),
                *stomped(1212, DOC, changed="2024-05-02T14:58:23.4000000Z", si="2024-05-01T10:15:30.1234567Z", entry_modified="2024-05-02T14:58:23.4000000Z"),
                mft(1213, DOC, si_created_at="2024-05-01T10:15:30.1234567Z", si_modified_at="2021-07-07T12:00:00.5550000Z", fn_created_at="2024-05-01T10:15:30.1234567Z"),
                mft(1214, TOOL, sequence_number=4, si_created_at="2019-03-01T09:00:00.0000000Z", si_modified_at="2019-03-01T09:00:00.0000000Z"),
                *stomped(1214, TOOL, changed="2024-05-06T14:58:23.4000000Z", si="", entry_modified="")[1:],
            ],
            "flagged": [],
        },
    },
    "ntfs.zero_subsecond": {
        "positive": {
            "rows": [
                mft(
                    1301,
                    TOOL,
                    si_created_at="2020-01-15T08:30:00.0000000Z",
                    si_modified_at="2020-01-15T08:30:00.0000000Z",
                    fn_created_at="2024-05-01T10:15:30.1234567Z",
                )
            ],
            "flagged": [0],
        },
        # Copied from a FAT stick: only the preserved $SI Modified has FAT (2 s) precision.
        "negative": {
            "rows": [
                mft(
                    1302,
                    DOC,
                    si_created_at="2024-05-01T10:15:30.1234567Z",
                    si_modified_at="2023-11-20T08:42:16.0000000Z",
                    fn_created_at="2024-05-01T10:15:30.1234567Z",
                )
            ],
            "flagged": [],
        },
    },
    "ntfs.fn_manipulation": {
        # WHY: Published NTFS experiment (inversecos 2022, "Timestomping $FN"): $SI set back to 2020, then the file moved.
        "positive": {
            "rows": [
                mft(
                    2050,
                    TOOL,
                    si_created_at="2020-05-19T12:34:56.0000000Z",
                    fn_created_at="2020-05-19T12:34:56.0000000Z",
                    fn_mft_modified_at="2020-05-19T12:34:56.0000000Z",
                ),
                usn(2050, r"\Users\analyst\Desktop\file.txt", ["FILE_CREATE"], "2022-04-21T02:45:38.0000000Z", 699),
                usn(2050, r"\Users\analyst\Desktop\file.txt", ["RENAME_OLD_NAME"], "2022-04-21T02:55:01.0000000Z", 700),
                usn(2050, TOOL, ["RENAME_NEW_NAME"], "2022-04-21T02:55:01.0010000Z", 701),
                usn(2050, TOOL, ["RENAME_NEW_NAME", "CLOSE"], "2022-04-21T02:55:01.0020000Z", 702),
            ],
            "flagged": [4],
        },
        # WHY: Published NTFS experiment (Galhuber/Luh, ARES 2021, 4.2.4 File Rename): a rename copies the $SI times to $FN, so
        # the $FN times of an ordinary file lie before its rename.
        "negative": {
            "rows": [
                mft(
                    2051,
                    DOC,
                    si_created_at="2023-01-10T08:00:00.0000000Z",
                    fn_created_at="2023-01-10T08:00:00.0000000Z",
                    fn_mft_modified_at="2023-01-10T08:00:00.0000000Z",
                ),
                usn(2051, r"\Users\analyst\Documents\draft.docx", ["RENAME_OLD_NAME"], "2024-05-01T10:00:00.0000000Z", 710),
                usn(2051, DOC, ["RENAME_NEW_NAME", "CLOSE"], "2024-05-01T10:00:00.0020000Z", 711),
                mft(2052, DOC, fn_created_at="2024-05-01T09:00:00.0000000Z", fn_mft_modified_at="2024-05-01T09:30:00.0000000Z"),
                usn(2052, r"\Users\analyst\Documents\new.docx", ["FILE_CREATE"], "2024-05-01T09:00:00.0010000Z", 712),
                usn(2052, DOC, ["RENAME_NEW_NAME", "CLOSE"], "2024-05-01T10:00:00.0020000Z", 713),
            ],
            "flagged": [],
        },
    },
    "ntfs.usn_basic_info_change": {
        "positive": {
            "rows": [
                mft(3100, TOOL, si_created_at="2020-02-02T02:02:02.0000000Z", si_modified_at="2020-02-02T02:02:02.0000000Z"),
                usn(3100, TOOL, ["DATA_EXTEND", "CLOSE"], "2024-05-01T09:59:00.0000000Z", 800),
                usn(3100, TOOL, ["BASIC_INFO_CHANGE", "CLOSE"], "2024-05-01T10:00:00.0000000Z", 801),
                # WHY: Record format: the same file, deleted later: its free record has the next sequence number.
                mft(3103, TOOL, in_use=False, sequence_number=6, si_created_at="2020-02-02T02:02:02.0000000Z", si_modified_at="2020-02-02T02:02:02.0000000Z"),
                usn(3103, TOOL, ["BASIC_INFO_CHANGE", "CLOSE"], "2024-05-01T10:00:00.0000000Z", 802, sequence_number=5),
            ],
            "flagged": [2, 4],
        },
        # Attribute change (hidden/archive bit) on a file edited the same morning.
        "negative": {
            "rows": [
                mft(3101, DOC, si_created_at="2024-04-20T09:00:00.1000000Z", si_modified_at="2024-05-01T09:30:00.1000000Z"),
                usn(3101, DOC, ["BASIC_INFO_CHANGE", "CLOSE"], "2024-05-01T10:00:00.0000000Z", 810),
                # WHY: Record format: MS FILE_RECORD_SEGMENT_HEADER.SequenceNumber: record 3102 was freed and now holds another, old file.
                mft(3102, TOOL, sequence_number=6, si_created_at="2020-02-02T02:02:02.0000000Z", si_modified_at="2020-02-02T02:02:02.0000000Z"),
                usn(3102, DOC, ["BASIC_INFO_CHANGE", "CLOSE"], "2024-05-01T10:00:00.0000000Z", 811, sequence_number=5),
            ],
            "flagged": [],
        },
    },
    "ntfs.time_inversion": {
        "positive": {
            "rows": [mft(4100, DOC, si_created_at="2024-05-01T10:15:30.1234567Z", si_modified_at="2021-07-07T12:00:00.5550000Z")],
            "flagged": [0],
        },
        # Created and first written in the same second (sub-second ordering noise).
        "negative": {
            "rows": [mft(4101, DOC, si_created_at="2024-05-01T10:15:30.9000000Z", si_modified_at="2024-05-01T10:15:30.4000000Z")],
            "flagged": [],
        },
    },
    "ntfs.ads_executable": {
        "positive": {
            "rows": [
                # ADS export file (name:stream) carrying an MZ header.
                fs_row(
                    "ads-stream-candidate",
                    r"C:\Users\analyst\Documents\notes.txt:svc.bin",
                    host_file_name="notes.txt",
                    stream_name="svc.bin",
                    stream_type="$DATA",
                    stream_family="embedded-windows-pe",
                    detected_signature_kind="windows-pe",
                    signature_hex="4d5a",
                ),
                # icat-recovered stream: only the sniffed kind, no signature bytes.
                fs_row(
                    "ads-stream-candidate",
                    r"C:\Users\Public\readme.txt:cfg",
                    host_file_path=r"C:\Users\Public\readme.txt",
                    host_file_name="readme.txt",
                    stream_name="cfg",
                    stream_type="$DATA",
                    stream_family="embedded-windows-pe",
                    detected_signature_kind="windows-pe",
                ),
            ],
            "flagged": [0, 1],
        },
        # Security-product tag stream (text) and a Zone.Identifier stream.
        "negative": {
            "rows": [
                fs_row(
                    "ads-stream-candidate",
                    r"C:\Users\analyst\Downloads\tool.zip:{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}",
                    host_file_name="tool.zip",
                    stream_name="{4c8cc155-6c1e-11d1-8e41-00c04fb9386d}",
                    stream_type="$DATA",
                    stream_family="named-data-stream",
                    detected_signature_kind="",
                    bounded_preview="scanned=1;engine=1.1.24000",
                ),
                fs_row(
                    "ads-stream-candidate",
                    r"C:\Users\analyst\Downloads\tool.zip:Zone.Identifier",
                    host_file_name="tool.zip",
                    stream_name="Zone.Identifier",
                    stream_type="$DATA",
                    stream_family="download-provenance",
                    detected_signature_kind="",
                    zone_id="3",
                ),
            ],
            "flagged": [],
        },
    },
    "ntfs.zone_identifier": {
        "positive": {
            "rows": [
                fs_row(
                    "zone-identifier",
                    r"C:\Users\analyst\Downloads\setup.zip:Zone.Identifier",
                    host_file_path=r"C:\Users\analyst\Downloads\setup.zip",
                    host_file_name="setup.zip",
                    stream_name="Zone.Identifier",
                    zone_id="3",
                    zone_name="internet",
                    host_url="https://downloads.example.com/files/setup.zip",
                    referrer_url="https://www.example.com/download",
                )
            ],
            "flagged": [0],
        },
        # Intranet share copy and an Internet-zone mark written without a HostUrl (saved mail attachment).
        "negative": {
            "rows": [
                fs_row(
                    "zone-identifier",
                    r"C:\Users\analyst\Documents\form.docx:Zone.Identifier",
                    host_file_name="form.docx",
                    stream_name="Zone.Identifier",
                    zone_id="1",
                    zone_name="local-intranet",
                    host_url="file://fileserver.corp.example/share/form.docx",
                ),
                fs_row(
                    "zone-identifier",
                    r"C:\Users\analyst\Documents\invoice.pdf:Zone.Identifier",
                    host_file_name="invoice.pdf",
                    stream_name="Zone.Identifier",
                    zone_id="3",
                    zone_name="internet",
                ),
            ],
            "flagged": [],
        },
    },
    "ntfs.deletion_trace": {
        "positive": {
            "rows": [
                fs_row(
                    "recycle-bin-entry",
                    r"C:\$Recycle.Bin\S-1-5-21-1000-1000-1000-1001\$IAB12CD.xlsx",
                    original_path=r"C:\Users\analyst\Documents\budget-2024.xlsx",
                    deleted_at="2024-05-01T10:20:00Z",
                    deleted_file_size=48213,
                    recycle_id="AB12CD.xlsx",
                ),
                mft(6100, r"\Users\analyst\Desktop\handover.docx", in_use=False),
            ],
            "flagged": [0, 1],
        },
        # Recycled shortcut, deleted temp file, deleted folder named like an archive, live document.
        "negative": {
            "rows": [
                fs_row(
                    "recycle-bin-entry",
                    r"C:\$Recycle.Bin\S-1-5-21-1000-1000-1000-1001\$IEF34GH.lnk",
                    original_path=r"C:\Users\analyst\Desktop\Old App.lnk",
                    deleted_at="2024-05-01T10:20:00Z",
                    deleted_file_size=1520,
                ),
                mft(6101, r"\Users\analyst\AppData\Local\Temp\~DF1A2B.tmp", in_use=False),
                mft(6102, r"\Users\analyst\Downloads\photos.zip", in_use=False, directory=True),
                mft(6103, DOC, in_use=True),
            ],
            "flagged": [],
        },
    },
    "ntfs.mass_change": {
        # Ransomware-style burst: 6 renames within 5 seconds (threshold lowered to 5 for the fixture).
        "positive": {
            "rows": burst(0, 1, 6, ["RENAME_NEW_NAME"]),
            "flagged": [0, 1, 2, 3, 4, 5],
            "params": {"window_seconds": 60, "min_count": 5},
        },
        # Same number of renames spread over a working hour, plus a write burst (not RENAME/DELETE).
        "negative": {
            "rows": [*burst(0, 600, 6, ["RENAME_NEW_NAME"]), *burst(3, 1, 6, ["DATA_EXTEND", "CLOSE"])],
            "flagged": [],
            "params": {"window_seconds": 60, "min_count": 5},
        },
    },
}
