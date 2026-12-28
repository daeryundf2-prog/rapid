"""File, page and note items of the Windows Search index, and whether the evidence still holds the files."""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.search_index import (
    WindowsSearchIndexProvider,
    index_rows,
)
from rapidtriage.core.e01.contract import E01_STAGE_CHECKPOINT_NAME
from rapidtriage.core.extraction_failures.existing_listing import (
    EXISTING_FILE_LOG_VERSION,
    existing_log_path,
)
from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events
from tests.test_search_index_mail import (
    LONG,
    SENT,
    TAGGED,
    index_image,
    mail,
    packed,
    runs,
)

SID = "{S-1-5-21-1-2-3-1001}"
INDEX = Path("ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb")
SYSTEM = ("Windows/explorer.exe", "Windows/System32/kernel32.dll", "Windows/System32/ntoskrnl.exe")
MISSING, FILE = "windows-search-missing-file", "windows-search-indexed-file"


def indexed(url: str, kind: str = "document", **values: object) -> dict[str, object]:
    return {"System_ItemUrl": url, "System_Kind": kind, **values}


ITEMS = [
    indexed("file:C:/Users/kim/Desktop/계획.docx"),
    indexed(
        "file:C:/Users/kim/Desktop/temp/unit price.xlsx",
        System_Size=(2048).to_bytes(8, "big"),
        System_Search_AutoSummary=packed(0, runs("단가표 초안")),
    ),
    indexed("file:C:/Users/KIM/Desktop", "folder"),
    indexed("file:C:/Users/kim/Desktop/temp", "folder"),
    indexed("file:C:/Users/lee/secret.txt"),
    indexed("file:D:/backup/a.zip"),
    indexed(f"csc://{SID}/server/share/b.pdf"),
    indexed(f"csc://{SID}", "folder"),
]
HELD = (*SYSTEM, "Users/kim/Desktop/계획.docx")


def collect(
    items: list[dict[str, object]], *, held: tuple[str, ...] = (), verified_drive: str = "",
    prepare: Callable[[Path], None] | None = None
) -> tuple[list, dict[str, object], list[str]]:
    """Rows of an index in a volume folder ``fs`` that holds the ``held`` files."""
    with tempfile.TemporaryDirectory() as tmp:
        volume = Path(tmp) / "fs"
        for name in held:
            (volume / name).parent.mkdir(parents=True, exist_ok=True)
            (volume / name).write_bytes(b"x")
        (volume / INDEX).parent.mkdir(parents=True)
        (volume / INDEX).write_bytes(index_image("SystemIndex_0A", "", "big", items))
        if prepare is not None:
            prepare(volume)
        provider = WindowsSearchIndexProvider(verified_volumes={volume: verified_drive})
        rows = list(provider.collect(volume))
    inventory = next(row for row in rows if "index_read" in row.details)
    return rows, inventory.details["index_read"], provider.collection_notes


def presence(rows: list) -> dict[str, object]:
    return {row.details["item_path"]: row.details["present_in_evidence"] for row in rows if "present_in_evidence" in row.details}


def extracted(**stats: int) -> Callable[[Path], None]:
    def write(volume: Path) -> None:
        manifest = {"recovered_root_manifest": {"native_extraction_stats": stats}} if stats else {}
        (volume.parent / E01_STAGE_CHECKPOINT_NAME).write_text(json.dumps(manifest), encoding="utf-8")

    return write


class SearchIndexFileTests(unittest.TestCase):
    def test_system_files_establish_neither_completeness_nor_drive_letter(self) -> None:
        items = [indexed(f"file:{drive}:/Users/kim/Desktop/{name}") for drive in "CD" for name in ("계획.docx", "gone.txt")]
        rows, summary, _ = collect(items, held=HELD)
        self.assertEqual(list(presence(rows).values()), [None] * 4)
        self.assertTrue(summary["presence_unknown_reason_ko"])
        rows, _, _ = collect(items, held=HELD, verified_drive="D:")
        self.assertEqual(list(presence(rows).values()), [None, None, True, False])
        rows, _, _ = collect(items, held=HELD, verified_drive="D:", prepare=extracted(files=4, errors=1))
        self.assertEqual(list(presence(rows).values()), [None, None, True, None])

    def test_index_in_selected_subtree_cannot_establish_presence_on_its_parent_volume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            volume = Path(tmp) / "fs"
            path = volume / INDEX
            path.parent.mkdir(parents=True)
            path.write_bytes(index_image("SystemIndex_0A", "", "big", ITEMS))
            for name in HELD:
                (volume / name).parent.mkdir(parents=True, exist_ok=True)
                (volume / name).touch()
            provider = WindowsSearchIndexProvider(verified_volumes={volume: "C:"})
            complete = presence(list(provider.collect(volume)))
            self.assertGreaterEqual(len(complete), 5)
            self.assertEqual(presence(list(provider.collect(volume.parent))), complete)
            for existing in (True, False):
                if not existing:
                    (volume / HELD[-1]).unlink()
                partial = presence(list(provider.collect(volume / "ProgramData")))
                self.assertEqual(partial, dict.fromkeys(complete))

    def test_a_volume_copy_names_the_files_that_are_gone(self) -> None:
        rows, summary, notes = collect(ITEMS, held=HELD, verified_drive="C:")

        self.assertEqual(
            presence(rows),
            {
                "C:\\Users\\kim\\Desktop\\계획.docx": True,
                "C:\\Users\\kim\\Desktop\\temp\\unit price.xlsx": False,
                "C:\\Users\\KIM\\Desktop": True,
                "C:\\Users\\kim\\Desktop\\temp": None,
                "C:\\Users\\lee\\secret.txt": None,
                "D:\\backup\\a.zip": None,
                "\\\\server\\share\\b.pdf": None,
            },
        )
        missing = [row for row in rows if row.artifact_type == MISSING]
        self.assertEqual([row.details["present_in_evidence"] for row in missing], [False])
        details = missing[0].details
        self.assertEqual((details["file_name"], details["extension"], details["size"]), ("unit price.xlsx", ".xlsx", 2048))
        self.assertEqual((details["body_excerpt"], details["modified_at"]), ("단가표 초안", "2024-05-01T08:00:00+00:00"))
        self.assertEqual((summary["file_rows"], summary["files_absent_from_evidence"], summary["files_presence_unknown"]), (7, 1, 4))
        self.assertEqual(summary["items_without_row"], {"csc": 1})
        self.assertTrue(any("7개를 읽음, 그중 1개는 지금 증거에 없음" in note for note in notes), notes)

    def test_drive_root_does_not_stop_the_index(self) -> None:
        rows, _summary, _notes = collect([ITEMS[0], indexed("file:C:/", "folder"), ITEMS[1]], held=HELD, verified_drive="C:")
        self.assertEqual(presence(rows), {
            "C:\\Users\\kim\\Desktop\\계획.docx": True,
            "C:\\": True,
            "C:\\Users\\kim\\Desktop\\temp\\unit price.xlsx": False,
        })

    def test_folder_attribute_decides_before_the_presence(self) -> None:
        with mock.patch.dict(TAGGED, System_FileAttributes=(300, LONG)):
            rows, _summary, _notes = collect([indexed("file:C:/Users/kim/Desktop/Empty", System_FileAttributes=0x10)], held=HELD, verified_drive="C:")
        (row,) = [row for row in rows if "present_in_evidence" in row.details]
        self.assertEqual((row.artifact_type, row.details["is_folder"], row.details["present_in_evidence"]), (FILE, True, None))

    def test_sid_comes_from_the_store_and_not_from_a_file_name(self) -> None:
        rows, _summary, _notes = collect([indexed(f"file:C:/Users/Public/문서-{SID}.txt"), indexed(f"csc://{SID}/server/share/b.pdf")], held=HELD, verified_drive="C:")
        self.assertEqual([row.details["user_sid"] for row in rows if "item_path" in row.details], ["", SID.strip("{}")])

    def test_shortened_name_counts_only_when_the_extraction_wrote_it_for_the_file(self) -> None:
        cut = "a" * 180
        url, held = f"file:C:/Users/kim/Desktop/{cut}b", (*HELD, f"Users/kim/Desktop/{cut}")
        path = f"C:\\Users\\kim\\Desktop\\{cut}b"

        def log(source: str) -> Callable[[Path], None]:
            def write(volume: Path) -> None:
                extracted(files=9)(volume)
                listing = existing_log_path(volume.parent)
                listing.parent.mkdir(parents=True, exist_ok=True)
                row = {"output_path": f"Users/kim/Desktop/{cut}", "source_path": source, "record": 40}
                listing.write_text(json.dumps({"log": EXISTING_FILE_LOG_VERSION}) + "\n" + json.dumps(row) + "\n", encoding="utf-8")

            return write

        for prepare, expected in (
            (None, False), (extracted(files=9), None), (log(f"Users/kim/Desktop/{cut}b"), True), (log(f"Users/kim/Desktop/{cut}c"), False),
        ):
            with self.subTest(expected=expected):
                rows, _summary, _notes = collect([indexed(url)], held=held, verified_drive="C:", prepare=prepare)
                self.assertEqual(presence(rows), {path: expected})

    def test_only_missing_files_reach_the_timeline(self) -> None:
        rows, _summary, _notes = collect(ITEMS[:2], held=HELD, verified_drive="C:")
        events = {
            row.artifact_type: [event["timestamp_kind"] for event in iter_artifact_detail_events(row.artifact_type, row.details)]
            for row in rows
            if row.artifact_type in (MISSING, FILE)
        }
        self.assertEqual(events, {FILE: [], MISSING: ["indexed-modified"]})

    def test_an_extracted_image_answers_only_when_nothing_was_left_out(self) -> None:
        gone = "C:\\Users\\lee\\secret.txt"
        whole, _summary, _notes = collect(ITEMS, held=HELD, verified_drive="C:", prepare=extracted(files=9, errors=0, truncated=0))
        self.assertIs(presence(whole)[gone], False)
        self.assertIsNone(presence(whole)["C:\\Users\\kim\\Desktop\\temp"], "an extraction keeps no empty folder")
        some_unread, _summary, _notes = collect(ITEMS, held=HELD, verified_drive="C:", prepare=extracted(files=9, errors=3))
        note = next(row.details["presence_note_ko"] for row in some_unread if row.details.get("item_path") == gone)
        self.assertIn("추출하지 못한 항목이 3개", note)
        for prepare in (extracted(files=9, truncated=4), extracted(files=9, disk_space_skips=1), extracted()):
            rows, summary, _notes = collect(ITEMS, held=HELD, verified_drive="C:", prepare=prepare)
            self.assertEqual(set(presence(rows).values()), {None})
            self.assertTrue(summary["presence_unknown_reason_ko"])

    def test_a_triage_folder_and_an_index_out_of_place_claim_nothing(self) -> None:
        rows, summary, notes = collect(ITEMS, held=HELD[1:])
        self.assertEqual((set(presence(rows).values()), summary["files_absent_from_evidence"]), ({None}, 0))
        self.assertTrue(any("일부 파일만 모은 증거" in note for note in notes), notes)

    def test_pages_and_notes_are_rows_of_their_own_and_mail_is_not_repeated(self) -> None:
        items = [
            indexed(
                f"iehistory://{SID}/http://intra.example.com/wiki",
                "",
                System_Link_TargetUrl="http://intra.example.com/wiki",
                System_Link_DateVisited=SENT,
            ),
            indexed(f"iehistory://{SID}/http://no-address", ""),
            indexed(f"iehistory://{SID}", "folder"),
            indexed(f"StickyNotes://{SID}/notes/1", "", System_Search_AutoSummary=packed(1, b"call Lee")),
            indexed(f"StickyNotes://{SID}/notes", "folder"),
            indexed(f"winrt://{SID}/LS/Desktop/ActivityData/ActivityHistory/9", ""),
            indexed("file:C:/mail/one.eml", "email", System_Subject="회신", System_Message_DateSent=SENT),
            mail("A1", "Inbox", System_Subject="견적"),
        ]
        rows, summary, _notes = collect(items)
        found = {row.artifact_type: row.details for row in rows}
        self.assertEqual([row.details["subject"] for row in rows if row.artifact_type == "email-message"], ["회신", "견적"])
        page = found["windows-search-indexed-page"]
        self.assertEqual((page["url"], page["browser"]), ("http://intra.example.com/wiki", "Internet Explorer"))
        self.assertEqual((page["visited_at"], page["visited_local"]), ("2024-05-01T08:00:00+00:00", "2024-05-02T01:30:05.250000"))
        note = found["windows-search-indexed-note"]
        self.assertEqual((note["body_excerpt"], note["user_sid"]), ("call Lee", "S-1-5-21-1-2-3-1001"))
        self.assertNotIn(FILE, found)
        self.assertEqual(summary["items_without_row"], {"iehistory": 2, "stickynotes": 1, "winrt": 1})

    def test_the_row_limit_is_told_and_does_not_hide_missing_files(self) -> None:
        held = tuple(f"Users/kim/{number}.txt" for number in range(4))
        items = [indexed(f"file:C:/{name}") for name in held] + [indexed("file:C:/Users/kim/gone.txt")]
        with mock.patch.object(index_rows, "PRESENT_FILE_LIMIT", 2):
            rows, summary, notes = collect(items, held=(*SYSTEM, *held), verified_drive="C:")
        self.assertEqual(list(presence(rows).values()), [True, True, False])
        self.assertEqual((summary["status"], summary["items_over_limit"]), ("partial", {"present_file": 2}))
        self.assertTrue(any("증거에 있는 파일·폴더 항목 2개는 상한" in note for note in notes), notes)

    def test_string_candidates_stay_only_for_an_index_that_cannot_be_decoded(self) -> None:
        def candidates(rows: list) -> list[str]:
            return [row.artifact_type for row in rows if row.artifact_type.startswith("windows-search-edb-pivot")]

        def damage(volume: Path) -> None:
            text = "C:\\Users\\kim\\Desktop\\plan.docx".encode("utf-16-le")
            (volume / INDEX).write_bytes(b"\x00\x00\x00\x00\xef\xcd\xab\x89" + bytes(4000) + text + bytes(4000))

        decoded, _summary, _notes = collect(ITEMS, held=HELD, verified_drive="C:")
        damaged, summary, _notes = collect(ITEMS, held=HELD, verified_drive="C:", prepare=damage)
        self.assertEqual((candidates(decoded), summary["table_decoded"]), ([], False))
        self.assertTrue(candidates(damaged))


if __name__ == "__main__":
    unittest.main()
