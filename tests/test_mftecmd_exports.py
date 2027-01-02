"""Every column that MFTECmd writes for $MFT, $J and $I30, through the export importer.

Source: EricZimmerman/MFTECmd at b6b90ae1c613: CsvOutput.cs (MftRecordWriter, "Leading", "Resident", "Trailing"),
JEntryOut.cs, I30Out.cs, MFTRecordOut.cs (FileListEntry), and Program.cs (GetOutName, WriteJson: one object per line in a
.json file; CSV times "yyyy-MM-dd HH:mm:ss.fffffff" in UTC, JSON times "yyyy-MM-ddTHH:mm:ss.fffffffZ").
"""

from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem import WindowsFilesystemProvider
from rapidtriage.core.timeline.artifact_events import extract_artifact_events
from rapidtriage.core.timeline.builder import TimelineBuilder
from rapidtriage.core.timeline.stats import TimelineStats
from rapidtriage.core.triage_rules import ntfs as ntfs_rules
from rapidtriage.core.triage_rules.base import RowView
from tests.triage_cases import row_refs, run_case

MFT_COLUMNS = ["EntryNumber", "SequenceNumber", "InUse", "ParentEntryNumber", "ParentSequenceNumber", "ParentPath", "FileName", "Extension", "FileSize", "ReferenceCount", "ReparseTarget", "IsDirectory", "HasAds", "IsAds", "SI<FN", "uSecZeros", "Copied", "SiFlags", "NameType", "Created0x10", "Created0x30", "LastModified0x10", "LastModified0x30", "LastRecordChange0x10", "LastRecordChange0x30", "LastAccess0x10", "LastAccess0x30", "UpdateSequenceNumber", "LogfileSequenceNumber", "SecurityId", "ObjectIdFileDroid", "LoggedUtilStream", "ZoneIdContents", "SourceFile", "ResidentDataBase64", "ResidentDataHex", "ResidentDataASCII", "ParseErrors", "ResidentDataDecoded"]
J_COLUMNS = ["Name", "Extension", "EntryNumber", "SequenceNumber", "ParentEntryNumber", "ParentSequenceNumber", "ParentPath", "UpdateSequenceNumber", "UpdateTimestamp", "UpdateReasons", "FileAttributes", "OffsetToData", "SourceFile"]
I30_COLUMNS = ["Offset", "FromSlack", "SelfMftEntry", "SelfMftSequence", "FileName", "Flags", "NameType", "ParentMftEntry", "ParentMftSequence", "CreatedOn", "ContentModifiedOn", "RecordModifiedOn", "LastAccessedOn", "PhysicalSize", "LogicalSize", "SourceFile", "ParentPath"]
FILE_LISTING_COLUMNS = ["FullPath", "Extension", "IsDirectory", "FileSize", "Created0x10", "LastModified0x10"]

MFT = {
    "EntryNumber": "50", "SequenceNumber": "3", "InUse": "False", "ParentEntryNumber": "40", "ParentPath": ".\\Users\\kim",
    "FileName": "보고서.docx", "FileSize": "1200", "SiFlags": "Archive", "Created0x10": "2024-01-01 00:00:00.1234567", "SI<FN": "True",
}
J = {
    "Name": "보고서.docx", "EntryNumber": "50", "SequenceNumber": "3", "ParentEntryNumber": "40", "ParentPath": ".\\Users\\kim",
    "UpdateSequenceNumber": "9001", "UpdateTimestamp": "2024-01-01 00:00:00.1234567", "UpdateReasons": "FileDelete|Close",
    "FileAttributes": "Archive",
}
I30 = {
    "Offset": "4176", "FromSlack": "True", "SelfMftEntry": "50", "SelfMftSequence": "3", "FileName": "보고서.docx", "Flags": "Archive|Hidden",
    "ParentMftEntry": "40", "ParentMftSequence": "2", "CreatedOn": "2024-01-01 00:00:00.1234567",
    "ContentModifiedOn": "2024-01-02 00:00:00.0000000", "RecordModifiedOn": "2024-01-03 00:00:00.0000000",
    "LastAccessedOn": "2024-01-04 00:00:00.0000000", "PhysicalSize": "4096", "LogicalSize": "1200", "ParentPath": ".\\Users\\kim",
}
PATH = ".\\Users\\kim\\보고서.docx"
CREATED = "2024-01-01T00:00:00.1234567+00:00"


class MftecmdExportTests(unittest.TestCase):
    def rows(self, name: str, data: str) -> list[dict[str, object]]:
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, name).write_text(data, encoding="utf-8-sig", newline="")
            return [{"artifact_type": row.artifact_type, **row.details} for row in WindowsFilesystemProvider().collect(Path(tmp))]

    def table(self, name: str, columns: list[str], *rows: Mapping[str, str]) -> list[dict[str, object]]:
        text = io.StringIO()
        writer = csv.DictWriter(text, columns)
        writer.writeheader()
        # WHY: Every column gets a value, so that one the importer mistakes for another changes the row (evidence loss).
        writer.writerows([{**{column: f"other-{column}" for column in columns if column not in row}, **row} for row in rows])
        found = self.rows(name, text.getvalue())
        self.assertEqual([sorted(row["raw"]) for row in found], [sorted(columns)] * len(rows))
        return found

    def test_mft_columns(self) -> None:
        live = {**MFT, "InUse": "True"}
        for name in ("20240101000000_MFTECmd_$MFT_Output.csv", "my-mft.csv"):
            with self.subTest(name=name):
                deleted, kept = self.table(name, MFT_COLUMNS, MFT, live)
                self.assertEqual(
                    {key: deleted[key] for key in ("artifact_type", "record_number", "parent_reference", "file_path", "timestamp", "deleted_hint")},
                    {
                        "artifact_type": "mft-record", "record_number": "50", "parent_reference": "40", "file_path": PATH,
                        "timestamp": CREATED, "deleted_hint": True,
                    },
                )
                self.assertFalse(kept["deleted_hint"])
                self.assertEqual((kept["file_size"], kept["file_attribute_names"], kept["sequence_number"]), (1200, ["Archive"], 3))

    def test_file_listing_columns(self) -> None:
        listing = {"FullPath": PATH, "Created0x10": "2024-01-01 00:00:00.1234567"}
        (row,) = self.table("20240101000000_MFTECmd_$MFT_Output_FileListing.csv", FILE_LISTING_COLUMNS, listing)
        self.assertEqual((row["artifact_type"], row["file_path"], row["timestamp"], row["deleted_hint"]), ("mft-record", PATH, CREATED, False))

    def test_usn_columns(self) -> None:
        for name in ("20240101000000_MFTECmd_$J_Output.csv", "mftecmd-journal.csv"):
            with self.subTest(name=name):
                deleted, created = self.table(name, J_COLUMNS, J, {**J, "UpdateReasons": "FileCreate", "ParentPath": ""})
                self.assertEqual(
                    {key: deleted[key] for key in ("artifact_type", "record_number", "parent_reference", "file_path", "timestamp", "reason", "deleted_hint")},
                    {
                        "artifact_type": "usn-record", "record_number": "50", "parent_reference": "40", "file_path": PATH, "timestamp": CREATED,
                        "reason": "FileDelete|Close", "deleted_hint": True,
                    },
                )
                self.assertEqual((created["file_path"], created["reason"], created["deleted_hint"]), ("보고서.docx", "FileCreate", False))

    def test_index_columns(self) -> None:
        for name in ("20240101000000_MFTECmd_$I30_Output.csv", "mftecmd-index.csv"):
            with self.subTest(name=name):
                slack, active = self.table(name, I30_COLUMNS, I30, {**I30, "FromSlack": "False"})
                expected = {
                    "artifact_type": "indx-slack-entry", "record_number": "50", "sequence_number": 3, "file_name": "보고서.docx",
                    "file_path": PATH, "index_directory": ".\\Users\\kim", "fn_created_at": CREATED,
                    "fn_modified_at": "2024-01-02T00:00:00.0000000+00:00", "fn_mft_modified_at": "2024-01-03T00:00:00.0000000+00:00",
                    "fn_accessed_at": "2024-01-04T00:00:00.0000000+00:00", "allocated_size": 4096, "file_size": 1200, "entry_offset": 4176,
                    "file_attribute_names": ["Archive", "Hidden"], "parent_reference_decoded": {"record_number": 40, "sequence_number": 2},
                    "in_use": None, "deleted_hint": None, "entry_region": "slack",
                }
                self.assertEqual({key: slack[key] for key in expected}, expected)
                self.assertEqual((active["in_use"], active["deleted_hint"], active["entry_region"]), (True, False, "allocated"))

    def test_json_is_one_object_per_line(self) -> None:
        stamp = "2024-01-01T00:00:00.1234567Z"
        cases = (
            ("$MFT", {**MFT, "EntryNumber": 50, "InUse": False, "Created0x10": stamp}, "mft-record"),
            ("$J", {**J, "EntryNumber": 50, "UpdateTimestamp": stamp}, "usn-record"),
            ("$I30", {**I30, "FromSlack": True, "SelfMftEntry": 50, "ContentModifiedOn": stamp}, "indx-slack-entry"),
        )
        for kind, row, artifact_type in cases:
            for count in (1, 2):
                with self.subTest(kind=kind, count=count):
                    data = (json.dumps(row, ensure_ascii=False) + "\r\n") * count
                    found = self.rows(f"20240101000000_MFTECmd_{kind}_Output.json", data)
                    self.assertEqual([item["artifact_type"] for item in found], [artifact_type] * count)
                    self.assertEqual((found[0]["record_number"], found[0]["file_path"], found[0]["timestamp"]), ("50", PATH, CREATED))

    def test_json_documents_are_still_read(self) -> None:
        for document in ({"rows": [MFT]}, [MFT]):
            for indent in (None, 1):
                with self.subTest(document=type(document), indent=indent):
                    (row,) = self.rows("mft.json", json.dumps(document, indent=indent))
                    self.assertEqual(row["record_number"], "50")

    def test_other_outputs_are_known_by_their_columns(self) -> None:
        """LogFileOut.cs, SdsOut.cs, BootOut.cs: some columns have the names of $MFT columns."""
        columns = {
            "$LogFile": "Lsn,TransactionId,RedoOperation,UndoOperation,TargetEntryNumber,EntryNumber,SequenceNumber,FileName,ParentPath,CreatedOn",
            "$SDS": "Hash,Id,Offset,OwnerSid,GroupSid,Control,SaclAceCount,UniqueSaclAceTypes,DaclAceCount,FileOffset,SourceFile",
            "$Boot": "EntryPoint,Signature,BytesPerSector,SectorsPerCluster,MftClusterBlockNumber,MftEntrySize,IndexEntrySize,SourceFile",
        }
        for kind, header in columns.items():
            for name in (f"20240101000000_MFTECmd_{kind}_Output", "my-mft-export"):
                with self.subTest(kind=kind, name=name):
                    names = header.split(",")
                    self.assertEqual(self.rows(f"{name}.csv", header + "\r\n" + ",".join("1" for _ in names) + "\r\n"), [])
                    self.assertEqual(self.rows(f"{name}.json", json.dumps(dict.fromkeys(names, "1")) + "\r\n"), [])

    def test_columns_outrank_the_name_of_another_output(self) -> None:
        for name in ("20240101000000_MFTECmd_$Boot_Output.csv", "usn-list.csv"):
            with self.subTest(name=name):
                (row,) = self.table(name, MFT_COLUMNS, MFT)
                self.assertEqual((row["artifact_type"], row["record_number"]), ("mft-record", "50"))


def stamp(day: int, fraction: str = "1234567") -> str:
    return f"2024-01-{day:02d} 00:00:00.{fraction}"


def utc(day: int, fraction: str = "1234567") -> str:
    return f"2024-01-{day:02d}T00:00:00.{fraction}+00:00"


LIVE = {
    **MFT, "InUse": "True", "IsAds": "False", "uSecZeros": "False", "SI<FN": "False",
    "Created0x10": stamp(1), "LastModified0x10": stamp(5), "LastRecordChange0x10": stamp(6), "LastAccess0x10": stamp(7),
}
BLANK = {f"{name}0x30": "" for name in ("Created", "LastModified", "LastRecordChange", "LastAccess")}


class MftTimeTests(unittest.TestCase):
    """GetCsvData (Program.cs): 0x30 is blank when equal to 0x10; without $SI three $FN times are in the 0x10 columns."""

    NAMES = ("created_at", "modified_at", "mft_modified_at", "accessed_at")

    def records(self, *rows: Mapping[str, str]) -> list[dict[str, object]]:
        text = io.StringIO()
        writer = csv.DictWriter(text, MFT_COLUMNS, restval="")
        writer.writeheader()
        writer.writerows([{**LIVE, **BLANK, **row} for row in rows])
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "mft.csv").write_text(text.getvalue(), encoding="utf-8-sig", newline="")
            return [
                {"artifact_type": row.artifact_type, "path": row.path, "provider": row.provider, "details": row.details}
                for row in WindowsFilesystemProvider().collect(Path(tmp))
            ]

    def times(self, details: Mapping[str, object], kind: str) -> list[object]:
        return [details.get(f"{kind}_{name}") for name in self.NAMES]

    def test_blank_file_name_time_equals_the_standard_information_time(self) -> None:
        (row,) = self.records({"Created0x30": stamp(3), "SI<FN": "True"})
        details = row["details"]
        self.assertEqual(self.times(details, "si"), [utc(1), utc(5), utc(6), utc(7)])
        self.assertEqual(self.times(details, "fn"), [utc(3), utc(5), utc(6), utc(7)])
        self.assertEqual(details["fn_times_same_as_si"], ["modified_at", "mft_modified_at", "accessed_at"])
        self.assertIs(details["si_created_before_fn"], True)
        self.assertNotIn("time_stomping_suspected", details)
        self.assertEqual(details["timestamp_stomping_analysis"]["anomaly_indicators"], ["created_at:sia-earlier-than-fna"])

    def test_record_without_standard_information_has_file_name_times_only(self) -> None:
        (row,) = self.records({"Created0x10": "", "Created0x30": stamp(3)})
        self.assertEqual(self.times(row["details"], "si"), [None] * 4)
        self.assertEqual(self.times(row["details"], "fn"), [utc(3), utc(5), utc(6), utc(7)])

    def test_times_without_a_stated_zone_are_not_named(self) -> None:
        """--dt can write any format; such text stays in ``raw``."""
        (row,) = self.records({"Created0x10": "01/02/2024 00:00", "Created0x30": stamp(3)})
        self.assertIsNone(row["details"].get("si_created_at"))
        self.assertEqual(row["details"]["fn_created_at"], utc(3))
        self.assertEqual(row["details"]["raw"]["Created0x10"], "01/02/2024 00:00")

    def test_timeline_counts_the_times_of_a_record_once(self) -> None:
        """A hard link is a second row of the record and an alternate stream repeats its host's row."""
        rows = self.records(
            {"Created0x30": stamp(3)},
            {"Created0x30": stamp(4), "FileName": "link.docx"},
            {"Created0x30": stamp(3), "FileName": "보고서.docx:Zone.Identifier", "IsAds": "True"},
        )
        self.assertEqual(self.times(rows[2]["details"], "si"), [None] * 4)
        builder = TimelineBuilder(TimelineStats())
        builder.extend(extract_artifact_events({"kind": "windows-filesystem", "artifacts": rows}, Path("artifacts.json")))
        events = {(event["timestamp_kind"], event["timestamp"][:10], event["timezone"]) for event in builder.events()}
        self.assertEqual(
            events,
            {
                ("si-created", "2024-01-01", "UTC"), ("si-modified", "2024-01-05", "UTC"), ("si-mft-modified", "2024-01-06", "UTC"),
                ("si-accessed", "2024-01-07", "UTC"), ("fn-created", "2024-01-03", "UTC"), ("fn-created", "2024-01-04", "UTC"),
            },
        )
        self.assertEqual(len(builder.events()), 6)

    def test_deleted_file_keeps_the_record_change_and_access_of_its_name(self) -> None:
        rows = self.records({"InUse": "False", "LastRecordChange0x30": stamp(4), "LastAccess0x30": stamp(8)})
        events = extract_artifact_events({"kind": "windows-filesystem", "artifacts": rows}, Path("artifacts.json"))
        times = {row["timestamp_kind"]: row["timestamp"] for row in events}
        self.assertEqual((times["fn-mft-modified"], times["fn-accessed"]), (utc(4), utc(8)))

    def test_whole_second_rule_reads_the_row(self) -> None:
        rows = self.records({"Created0x30": stamp(3)}, {"EntryNumber": "51", "Created0x10": stamp(1, "0000000"), "LastModified0x10": stamp(5, "0000000"), "Created0x30": stamp(1)})
        hits = [
            index
            for index, row in enumerate(rows)
            if ntfs_rules.ZeroSubsecond().apply(RowView(kind="windows-filesystem", collection="artifacts", source_kind="", index=index, row=row), None)
        ]
        self.assertEqual(hits, [1])


class UsnReasonTests(unittest.TestCase):
    """Usn/UsnEntry.cs of EricZimmerman/MFT at 9e7d413eed46: enum UpdateReasonFlag; MFTECmd joins the names with "|"."""

    def collect(self, reasons: list[str], *mft_rows: Mapping[str, str], more: tuple[str, ...] = ()) -> list[dict[str, object]]:
        """Rows of one $MFT and one $J export; ``more`` names further $MFT exports in the same folder, without rows of the file."""
        with tempfile.TemporaryDirectory() as tmp:
            for name, columns, rows in (
                ("20240101000000_MFTECmd_$MFT_Output.csv", MFT_COLUMNS, mft_rows),
                ("20240101000000_MFTECmd_$J_Output.csv", J_COLUMNS, [{**J, "UpdateReasons": reason, "UpdateTimestamp": stamp(9)} for reason in reasons]),
                *((name, MFT_COLUMNS, [{**LIVE, "EntryNumber": "77"}]) for name in more),
            ):
                with Path(tmp, name).open("w", encoding="utf-8-sig", newline="") as handle:
                    writer = csv.DictWriter(handle, columns, restval="")
                    writer.writeheader()
                    writer.writerows(rows)
            return [{"kind": row.provider, "row": row.to_dict()} for row in WindowsFilesystemProvider().collect(Path(tmp))]

    def flagged(self, rows: list[dict[str, object]], rule: str, **params: object) -> list[object]:
        refs, _expected, summary = run_case({"rows": rows, "params": params}, rule)
        self.assertFalse(summary["rule_errors"])
        return [spec["row"]["details"].get("reason") for spec, ref in zip(rows, row_refs(rows)) if ref in refs]

    def test_set_back_times_are_found_with_both_exports(self) -> None:
        """Palmbach/Breitinger, DFRWS EU 2020, 5.3: BASIC_INFO_CHANGE dates the change of the $SI times."""
        for reasons, hits in ((["FileCreate|DataExtend|Close", "BasicInfoChange|Close"], 1), (["FileCreate|DataExtend|BasicInfoChange|Close"], 0)):
            with self.subTest(reasons=reasons):
                rows = self.collect(reasons, {**LIVE, **BLANK, "Created0x30": stamp(9)})
                self.assertEqual(len(self.flagged(rows, "ntfs.si_before_fn", min_delta_seconds=1)), hits)

    def test_every_name_of_the_enum_has_its_windows_name(self) -> None:
        """Windows names: Microsoft Learn, USN_RECORD_V3 (USN_REASON_*)."""
        names = {
            "BasicInfoChange": "BASIC_INFO_CHANGE", "Close": "CLOSE", "CompressionChange": "COMPRESSION_CHANGE", "DataExtend": "DATA_EXTEND",
            "DataOverwrite": "DATA_OVERWRITE", "DataTruncation": "DATA_TRUNCATION", "EaChange": "EA_CHANGE", "EncryptionChange": "ENCRYPTION_CHANGE",
            "FileCreate": "FILE_CREATE", "FileDelete": "FILE_DELETE", "HardLinkChange": "HARD_LINK_CHANGE", "IndexableChange": "INDEXABLE_CHANGE",
            "IntegrityChange": "INTEGRITY_CHANGE", "NamedDataExtend": "NAMED_DATA_EXTEND", "NamedDataOverwrite": "NAMED_DATA_OVERWRITE",
            "NamedDataTruncation": "NAMED_DATA_TRUNCATION", "ObjectIdChange": "OBJECT_ID_CHANGE", "RenameNewName": "RENAME_NEW_NAME",
            "RenameOldName": "RENAME_OLD_NAME", "ReparsePointChange": "REPARSE_POINT_CHANGE", "SecurityChange": "SECURITY_CHANGE",
            "StreamChange": "STREAM_CHANGE", "TransactedChange": "TRANSACTED_CHANGE",
        }
        cases = {"|".join(names): (list(names.values()), "rename-old-and-new"), "2147487744": (["RENAME_OLD_NAME", "CLOSE"], "rename-old-name"), "NewReason|Close": (["NewReason", "CLOSE"], "")}
        rows = self.collect(list(cases))
        for spec, (text, (flags, hint)) in zip(rows, cases.items(), strict=True):
            details = spec["row"]["details"]
            with self.subTest(text=text):
                self.assertEqual((details["reason_flags"], details["rename_hint"]), (flags, hint))
                self.assertEqual((details["reason"], details["raw"]["UpdateReasons"]), (text, text))

    def test_rename_rule_joins_the_mft_and_usn_exports(self) -> None:
        """The journal has the creation and the rename on 9 January, $FN says that the file was created on 1 January."""
        rows = self.collect(["FileCreate", "RenameNewName|Close", "DataExtend|Close"], {**LIVE, **BLANK})
        self.assertEqual(self.flagged(rows, "ntfs.fn_manipulation"), ["RenameNewName|Close"])
        renamed = self.collect(["RenameNewName|Close"], {**LIVE, **BLANK})
        self.assertEqual(self.flagged(renamed, "ntfs.fn_manipulation"), [])

    def test_exports_are_joined_by_file_reference_and_volume(self) -> None:
        """$SI modified is 5 January, the attribute change 9 January. NTFS raises the sequence number when it frees a record."""
        live = {**LIVE, **BLANK}
        cases = {
            "same file": ([live], (), True),
            "its alternate stream follows": ([live, {**live, "IsAds": "True"}], (), True),
            "deleted later": ([{**live, "InUse": "False", "SequenceNumber": "4"}], (), True),
            "record used by another file": ([{**live, "SequenceNumber": "4"}], (), False),
            "two $MFT exports in one folder": ([live], ("20240102000000_MFTECmd_$MFT_Output.csv",), False),
        }
        for name, (mft_rows, more, joined) in cases.items():
            with self.subTest(case=name):
                rows = self.collect(["BasicInfoChange|Close"], *mft_rows, more=more)
                self.assertEqual(self.flagged(rows, "ntfs.usn_basic_info_change"), ["BasicInfoChange|Close"] if joined else [])

    def test_mass_deletion_rule_counts_usn_export_rows(self) -> None:
        rows = self.collect(["FileDelete|Close"] * 3 + ["FileCreate"])
        self.assertEqual(self.flagged(rows, "ntfs.mass_change", min_count=3), ["FileDelete|Close"] * 3)
        self.assertEqual(self.flagged(rows, "ntfs.mass_change", min_count=4), [])


if __name__ == "__main__":
    unittest.main()
