"""One pass over a decoded Windows Search index: mail, file and folder, web page and note rows."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from ....core.models import ArtifactRecord
from ...email_pst.constants import EXPORT_ITEM_LIMIT
from ...email_pst.records import base_details
from ..evidence_presence import EvidenceTree, Presence
from .constants import SEARCH_EDB_PATH
from .file_items import (
    FILE_TYPE,
    ITEM_PROPERTIES,
    MISSING_FILE_TYPE,
    NOTE_TYPE,
    PAGE_TYPE,
    file_row,
    indexed_file_path,
    is_folder,
    note_row,
    page_row,
)
from .mail_items import MAIL_PROPERTIES, RECOVERY_METHOD, is_mail_item, mail_index_rows
from .property_store import IndexItem, IndexReadStatus, read_db_items, read_edb_items

ROWS_PARSER_VERSION = "windows-search-index-rows-v10"
# WHY: the evidence itself lists a file it still holds, so those rows may not crowd out the missing files.
PRESENT_FILE_LIMIT = 50_000
_MAIL, _FILE, _PRESENT_FILE, _PAGE, _NOTE = "mail", "file", "present_file", "page", "note"
_KIND_KO = {_MAIL: "메일", _FILE: "파일·폴더", _PRESENT_FILE: "증거에 있는 파일·폴더", _PAGE: "웹 페이지", _NOTE: "메모"}
_NOT_CHECKED = Presence(None)
_STORE_KIND = {"file": _FILE, "csc": _FILE, "iehistory": _PAGE, "winrt": _PAGE, "stickynotes": _NOTE}
_STORE_KO = {
    "csc": "오프라인 파일 폴더", "iehistory": "방문 기록 폴더", "mapi15": "Outlook 폴더", "stickynotes": "메모 폴더",
    "winrt": "앱 활동",
}  # fmt: skip


@dataclass
class _Selection:
    """Sorts the items of one index by what they describe, before their other properties are read."""

    tree: EvidenceTree
    kind: str = ""
    presence: Presence = _NOT_CHECKED
    accepted: Counter[str] = field(default_factory=Counter)
    left_out: Counter[str] = field(default_factory=Counter)
    other_stores: Counter[str] = field(default_factory=Counter)

    def accepts(self, item: IndexItem) -> bool:
        url = item.text("System_ItemUrl")
        store, _colon, rest = url.partition(":")
        store = store.lower()
        self.kind = _MAIL if is_mail_item(item) else _STORE_KIND.get(store, "")
        if not self.kind or _has_no_row(self.kind, store, rest):
            self.other_stores[store or "주소 없음"] += 1
            return False
        group, limit = self.kind, EXPORT_ITEM_LIMIT
        if self.kind == _FILE:
            self.presence = self.tree.presence(indexed_file_path(item), folder=is_folder(item))
            if self.presence.state:
                group, limit = _PRESENT_FILE, PRESENT_FILE_LIMIT
        if self.accepted[group] >= limit:
            self.left_out[group] += 1
            return False
        self.accepted[group] += 1
        return True


def _has_no_row(kind: str, store: str, rest: str) -> bool:
    """Items that stand for the store itself (``iehistory://{SID}``, ``StickyNotes://{SID}/notes``), or app activity."""
    if store == "file" or kind == _MAIL:
        return False
    parts = [part for part in rest.split("/") if part]
    return len(parts) < (3 if kind == _NOTE else 2) or store == "winrt" and "ActivityData" in parts


def _index_volume(index_path: Path) -> Path | None:
    """The volume folder of a search index in its original place; ``None`` for one that is elsewhere."""
    parts = tuple(part.casefold() for part in index_path.parts[-len(SEARCH_EDB_PATH) : -1])
    at_home = parts == tuple(part.casefold() for part in SEARCH_EDB_PATH[:-1])
    return index_path.parents[len(SEARCH_EDB_PATH) - 1] if at_home else None


def search_index_rows(
    path: Path, inventory_hashes: Mapping[str, object], root: Path, *, verified_volumes: Mapping[Path, str] | None = None
) -> tuple[list[ArtifactRecord], dict[str, object]]:
    """``(rows, what was read)`` of one ``Windows.edb`` or ``Windows.db``."""
    status = IndexReadStatus()
    reader = read_db_items if path.suffix.lower() == ".db" else read_edb_items
    volume = _index_volume(path)
    if volume is not None and not volume.is_relative_to(root):
        volume = None
    drive = verified_volumes.get(volume, "") if verified_volumes and volume is not None else ""
    tree = EvidenceTree(volume, system_volume=True, verified_drive=drive)
    selection = _Selection(tree)
    mails: list[IndexItem] = []
    records: list[ArtifactRecord] = []
    base = base_details(
        source_path=path.resolve(),
        source_sha256=str(inventory_hashes.get("sha256") or ""),
        source_format="windows-search-db" if reader is read_db_items else "windows-search-edb",
        recovery_method=RECOVERY_METHOD,
        parser_version=ROWS_PARSER_VERSION,
    )
    for item in reader(path, MAIL_PROPERTIES | ITEM_PROPERTIES, selection.accepts, status):
        if status.hashes:
            base["source_sha256"] = status.hashes.get("sha256", "")
            base.update(status.citation)
        if selection.kind == _MAIL:
            mails.append(item)
        elif selection.kind == _FILE:
            records.append(file_row(item, selection.presence, base))
        elif (row := page_row(item, base) if selection.kind == _PAGE else note_row(item, base)) is not None:
            records.append(row)
        else:
            selection.other_stores[item.text("System_ItemUrl").partition(":")[0].lower()] += 1
    mail_records, mail_counts = mail_index_rows(mails, base)
    return [*mail_records, *records], _summary(status, selection, records, mail_counts)


def _summary(
    status: IndexReadStatus, selection: _Selection, records: list[ArtifactRecord], mail_counts: Mapping[str, int]
) -> dict[str, object]:
    types = Counter(record.artifact_type for record in records)
    unknown = sum(record.artifact_type == FILE_TYPE and record.details["present_in_evidence"] is None for record in records)
    status.limitations.extend(
        f"{_KIND_KO[kind]} 항목 {count:,}개는 상한에 걸려 행으로 만들지 않음" for kind, count in selection.left_out.items()
    )
    unsound = status.unreadable_pages or status.cut_pages or status.damaged_pages or status.suspect_pages
    lost = unsound or status.unreadable_items or status.unreadable_values or status.limitations
    return {
        "status": "error" if status.error else "partial" if lost else "read",
        "table": status.table,
        "table_decoded": bool(status.table and not status.error and (status.items or not unsound)),
        "indexed_items": status.items,
        **mail_counts,
        "file_rows": types[FILE_TYPE] + types[MISSING_FILE_TYPE],
        "page_rows": types[PAGE_TYPE],
        "note_rows": types[NOTE_TYPE],
        "files_absent_from_evidence": types[MISSING_FILE_TYPE],
        "files_presence_unknown": unknown,
        "presence_unknown_reason_ko": selection.tree.unknown_ko,
        "items_without_row": dict(selection.other_stores),
        "items_over_limit": dict(selection.left_out),
        "unreadable_items": status.unreadable_items,
        "unreadable_pages": status.unreadable_pages,
        "cut_pages": status.cut_pages,
        "damaged_pages": status.damaged_pages,
        "unchecked_pages": status.unchecked_pages,
        "unreadable_values": dict(status.unreadable_values),
        "limitations": status.limitations,
        "error": status.error,
        "parser_version": ROWS_PARSER_VERSION,
    }


def search_index_notes(path: Path, summary: Mapping[str, object]) -> list[str]:
    """Korean notes for the run: what the index gave, and what could not be read of it."""
    notes: list[str] = []
    if summary["mail_rows"]:
        notes.append(
            f"{path.name}: 검색 색인에서 메일 {summary['mail_rows']:,}건, 첨부 {summary['attachment_rows']:,}건을 읽음"
            "(본문은 앞부분만, 메일함에는 이미 없을 수 있음)"
        )
    if summary["file_rows"]:
        note = f"{path.name}: 검색 색인에서 파일·폴더 {summary['file_rows']:,}개를 읽음"
        if summary["files_absent_from_evidence"]:
            note += f", 그중 {summary['files_absent_from_evidence']:,}개는 지금 증거에 없음"
        if summary["files_presence_unknown"] and not summary["presence_unknown_reason_ko"]:
            note += f", {summary['files_presence_unknown']:,}개는 있는지 확인하지 못함(다른 볼륨, 빈 폴더 등)"
        notes.append(note)
        if summary["presence_unknown_reason_ko"]:
            notes.append(f"{path.name}: 색인의 파일이 지금 증거에 있는지 확인하지 못함({summary['presence_unknown_reason_ko']})")
    if summary["other_outlook_items"]:
        notes.append(f"{path.name}: 일정·연락처 등 메일이 아닌 Outlook 항목 {summary['other_outlook_items']:,}건을 색인 항목으로 기록함")
    if skipped := summary["items_without_row"]:
        listed = ", ".join(f"{_STORE_KO.get(store, store)} {count:,}개" for store, count in skipped.items())
        notes.append(f"{path.name}: 행으로 만들지 않은 색인 항목: {listed}")
    lost = [
        (summary["unreadable_items"], "항목"),
        (max(summary["unreadable_pages"], summary["cut_pages"]), "페이지"),
        (sum(summary["unreadable_values"].values()), "값"),
    ]
    if any(count for count, _noun in lost):
        notes.append(f"{path.name}: 읽지 못한 색인 " + ", ".join(f"{noun} {count:,}개" for count, noun in lost if count))
    if summary["damaged_pages"]:
        notes.append(
            f"{path.name}: 색인 페이지 {summary['damaged_pages']:,}개는 읽었지만 체크섬이 맞지 않음. "
            "그 페이지의 행은 빠졌거나 값이 틀릴 수 있음(읽은 행에는 page_checksum 표시)"
        )
    if summary["unchecked_pages"]:
        notes.append(
            f"{path.name}: 색인 페이지 {summary['unchecked_pages']:,}개에는 체크섬이 없음(옛 형식이거나 다른 내용이 덮어쓴 페이지). "
            "그 페이지의 행이 빠졌거나 값이 틀려도 알 수 없음"
        )
    if summary["limitations"]:
        notes.append(f"{path.name}: " + "; ".join(str(item) for item in summary["limitations"]))
    if summary["error"]:
        notes.append(f"{path.name}: 색인의 항목을 읽지 못함({summary['error']})")
    return notes
