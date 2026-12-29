"""File, folder, web page and note items of the Windows Search index.

The index keeps a file's properties and the beginning of its text after the file is gone, so each file
row says whether the scanned evidence still holds the path (``present_in_evidence``).
"""

from __future__ import annotations

import ntpath
import re
from collections.abc import Mapping

from ....core.models import ArtifactRecord
from ..evidence_presence import Presence
from .constants import PROVIDER_NAME
from .property_store import IndexItem

ITEM_PROPERTIES = frozenset(
    {
        "Microsoft_IE_TargetUrl", "Microsoft_IE_Title", "Microsoft_IE_VisitCount", "System_DateAccessed",
        "System_DateCreated", "System_DateModified", "System_Document_LastAuthor", "System_FileAttributes",
        "System_FileName", "System_FileOwner", "System_History_VisitCount", "System_ItemAuthors",
        "System_ItemNameDisplay", "System_ItemPathDisplay", "System_ItemTypeText", "System_ItemUrl", "System_Kind",
        "System_Link_DateVisited", "System_Link_TargetParsingPath", "System_Link_TargetUrl", "System_Search_AutoSummary",
        "System_Search_GatherTime", "System_Size", "System_Title",
    }
)  # fmt: skip
FILE_TYPE = "windows-search-indexed-file"
MISSING_FILE_TYPE = "windows-search-missing-file"
PAGE_TYPE = "windows-search-indexed-page"
NOTE_TYPE = "windows-search-indexed-note"
_DRIVE_URL = re.compile(r"^file:/*([A-Za-z]:)(.*)$", re.IGNORECASE | re.DOTALL)
_SHARE_URL = re.compile(r"^(?:file://|csc://\{[^}]*\}/)([^/].*)$", re.IGNORECASE | re.DOTALL)
# WHY: in the URL format of the per-user stores (``csc://{SID}/...``) the SID is that of their user; in a file name the text
# says nothing.
_STORE_SID = re.compile(r"^(?!file:)[a-z0-9]+://\{(S-1-[\d-]+)\}", re.IGNORECASE)
_DIRECTORY = 0x10
_UNSET_YEAR = "1601-"
_BODY_NOTE_KO = "본문은 색인이 보관한 앞부분입니다."
_LOCAL_VISIT_NOTE_KO = "색인이 이 PC의 현지 시각으로 적은 값이라 시간대를 알 수 없습니다."


def indexed_file_path(item: IndexItem) -> str:
    """The Windows path of a file item.

    ``System_ItemPathDisplay`` shows localized names (``C:\\Users\\Public\\Public Desktop``), so the path comes from
    the item's address, which holds the real one.
    """
    url = item.text("System_ItemUrl")
    if drive := _DRIVE_URL.match(url):
        return drive.group(1).upper() + drive.group(2).replace("/", "\\")
    if share := _SHARE_URL.match(url):
        return "\\\\" + share.group(1).replace("/", "\\")
    return url


def is_folder(item: IndexItem) -> bool:
    attributes = item.integer("System_FileAttributes")
    # WHY: the Windows 7 index format stores System_IsFolder as false for every folder.
    return bool(attributes & _DIRECTORY) if attributes is not None else item.texts("System_Kind") == ["folder"]


def _time(item: IndexItem, name: str) -> str:
    """The time, or nothing for an unset one, which the index stores as the first ticks of 1601."""
    value = item.time(name)
    return "" if value.startswith(_UNSET_YEAR) else value


def _row(artifact_type: str, item: IndexItem, base: Mapping[str, object], details: Mapping[str, object]) -> ArtifactRecord:
    sid = _STORE_SID.match(item.text("System_ItemUrl"))
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=str(base["source_path"]),
        supported=True,
        details={
            **base,
            **details,
            "user_sid": sid.group(1) if sid else "",
            "item_url": item.text("System_ItemUrl"),
            "index_item_id": item.item_id,
            "index_gathered_at": _time(item, "System_Search_GatherTime"),
            "index_marked_deleted": item.record_deleted,
            "source_offset": item.offset,
            "source_locator": dict(item.locator),
            **item.damage_fields(),
        },
    )


def file_row(item: IndexItem, presence: Presence, base: Mapping[str, object]) -> ArtifactRecord:
    path = indexed_file_path(item)
    folder = is_folder(item)
    shown = item.text("System_ItemPathDisplay")
    details: dict[str, object] = {
        "present_in_evidence": presence.state,
        "presence_note_ko": presence.note_ko,
        "item_path": path,
        "display_path": shown if shown != path else "",
        "file_name": ntpath.basename(path),
        "extension": "" if folder else ntpath.splitext(path)[1].lower(),
        "is_folder": folder,
        "size": None if folder else item.integer("System_Size"),
        "created_at": _time(item, "System_DateCreated"),
        "modified_at": _time(item, "System_DateModified"),
        "accessed_at": _time(item, "System_DateAccessed"),
        "owner": item.text("System_FileOwner"),
        "item_kind": item.text("System_Kind"),
        "item_type": item.text("System_ItemTypeText"),
        "title": item.text("System_Title"),
        "author": item.text("System_ItemAuthors"),
        "last_author": item.text("System_Document_LastAuthor"),
        "link_target": item.text("System_Link_TargetParsingPath") or item.text("System_Link_TargetUrl"),
        "body_excerpt": item.text("System_Search_AutoSummary"),
    }
    # WHY: a type of its own lets the console list the missing files and puts only their times on the timeline;
    # the evidence itself dates a file it still holds.
    return _row(MISSING_FILE_TYPE if presence.state is False else FILE_TYPE, item, base, details)


def page_row(item: IndexItem, base: Mapping[str, object]) -> ArtifactRecord | None:
    """A page of Internet Explorer or Edge history; ``None`` for a browser item without an address."""
    address = item.text("System_ItemUrl")
    url = item.text("Microsoft_IE_TargetUrl") or item.text("System_Link_TargetUrl")
    if not url:
        return None
    from_ie = address.lower().startswith("iehistory:")
    chromium = "/Microsoft Edge/" in address
    visited = _time(item, "System_Link_DateVisited")
    # WHY: System.Link.DateVisited of Internet Explorer and the first Edge is the PC's local time (hours off the
    # item's own UTC time and its gather time); Chromium Edge writes UTC.
    local = "" if chromium else visited.partition("+")[0]
    details = {
        "url": url,
        "title": item.text("Microsoft_IE_Title") or item.text("System_Title"),
        "visited_at": _time(item, "System_DateModified") if from_ie else visited if chromium else "",
        "visited_local": local,
        "visited_local_note_ko": _LOCAL_VISIT_NOTE_KO if local else "",
        "visit_count": item.integer("Microsoft_IE_VisitCount") or item.integer("System_History_VisitCount"),
        "browser": "Internet Explorer" if from_ie else "Microsoft Edge",
        "page_list": _page_list(address),
    }
    return _row(PAGE_TYPE, item, base, details)


def _page_list(address: str) -> str:
    for part, label in (("/RecentlyClosed/", "최근에 닫은 탭"), ("/QuickLinks/", "자주 가는 사이트")):
        if part in address:
            return label
    return "방문 기록"


def note_row(item: IndexItem, base: Mapping[str, object]) -> ArtifactRecord | None:
    """A Sticky Notes item; ``None`` for one without text or title."""
    text = item.text("System_Search_AutoSummary")
    title = item.text("System_Title") or item.text("System_ItemNameDisplay")
    if not text and not title:
        return None
    details = {
        "note_app": "스티커 메모",
        "title": "" if " ".join(text.split()).startswith(" ".join(title.split())) else title,
        "body_excerpt": text,
        "body_note_ko": _BODY_NOTE_KO if text else "",
        "modified_at": _time(item, "System_DateModified"),
    }
    return _row(NOTE_TYPE, item, base, details)
