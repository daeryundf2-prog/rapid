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

MFT_COLUMNS = ["EntryNumber", "SequenceNumber", "InUse", "ParentEntryNumber", "ParentSequenceNumber", "ParentPath", "FileName", "Extension", "FileSize", "ReferenceCount", "ReparseTarget", "IsDirectory", "HasAds", "IsAds", "SI<FN", "uSecZeros", "Copied", "SiFlags", "NameType", "Created0x10", "Created0x30", "LastModified0x10", "LastModified0x30", "LastRecordChange0x10", "LastRecordChange0x30", "LastAccess0x10", "LastAccess0x30", "UpdateSequenceNumber", "LogfileSequenceNumber", "SecurityId", "ObjectIdFileDroid", "LoggedUtilStream", "ZoneIdContents", "SourceFile", "ResidentDataBase64", "ResidentDataHex", "ResidentDataASCII", "ParseErrors", "ResidentDataDecoded"]
J_COLUMNS = ["Name", "Extension", "EntryNumber", "SequenceNumber", "ParentEntryNumber", "ParentSequenceNumber", "ParentPath", "UpdateSequenceNumber", "UpdateTimestamp", "UpdateReasons", "FileAttributes", "OffsetToData", "SourceFile"]
I30_COLUMNS = ["Offset", "FromSlack", "SelfMftEntry", "SelfMftSequence", "FileName", "Flags", "NameType", "ParentMftEntry", "ParentMftSequence", "CreatedOn", "ContentModifiedOn", "RecordModifiedOn", "LastAccessedOn", "PhysicalSize", "LogicalSize", "SourceFile", "ParentPath"]
FILE_LISTING_COLUMNS = ["FullPath", "Extension", "IsDirectory", "FileSize", "Created0x10", "LastModified0x10"]

MFT = {
    "EntryNumber": "50", "SequenceNumber": "3", "InUse": "False", "ParentEntryNumber": "40", "ParentPath": ".\\Users\\kim",
    "FileName": "보고서.docx", "SiFlags": "Archive", "Created0x10": "2024-01-01 00:00:00.1234567", "SI<FN": "True",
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


if __name__ == "__main__":
    unittest.main()
