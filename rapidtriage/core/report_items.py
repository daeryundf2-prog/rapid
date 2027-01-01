"""The included items of a report in plain words: what each one is, where it was, when, and what the examiner said.

What a kind of record shows comes from the family catalogue the console's record view uses
(``triage_rules/catalog``), so a new kind of record needs a catalogue entry and no code here.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

from ..artifacts.windows.filesystem.recycle_bin import parse_recycle_bin_i_file
from .case import TIMESTAMP_KEYS, source_row_time, source_row_zone
from .docs.redaction import mask_shown_text
from .evidence_display import EVIDENCE_SEPARATOR, EvidenceDisplay, EvidencePath
from .evidence_zone import field_time_zone
from .files.recorded_times import is_copy_time
from .image_thumbnail import report_picture
from .report_codes import comparison_text
from .report_evidence import file_name, size_text
from .report_markdown import LINE_BREAK, markdown_code, markdown_lines, markdown_text
from .report_run_record import mapping, rows
from .report_text import (
    CATEGORY_LABELS,
    REVIEW_LABELS,
    event_text,
    label,
)
from .report_times import instant, time_cell, time_lines
from .source_file_info import zeroed_files
from .submission import (
    UNHASHED_LOCKED,
    UNHASHED_NOT_RECOVERED,
    UNHASHED_READ_ERROR,
    cited_row,
)
from .timeline.time_kinds import time_kind_label
from .triage_rules.catalog import Catalog, load_catalog
from .zip_members import ARCHIVED_SOURCE_SEPARATOR

EXCERPT_LIMIT = 400
VALUE_LIMIT = 600
LIST_LIMIT = 20
PICTURE_SIZE = 640
PICTURE_SUFFIXES = frozenset({".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp"})
_TITLE_KEYS = (
    "subject", "title", "conversation_title", "friendly_name", "target_name", "host_file_name", "original_name",
    "executable_hint", "application_name", "value_name", "entry_name", "display_name", "name", "url",
)
_TARGET_KEYS = ("executable_path", "target_path")
_NAMED_BY_TARGET = frozenset({"browser-download"})
_EXCERPT_KEYS = ("body_preview", "body_excerpt", "preview", "message_text")
_ALWAYS_SHOWN = frozenset({"attachment", "person", "person_sender", "person_recipient"})
_BARE_TIME = "시각"
_TIME_KINDS = {
    "sent": "보낸 시각",
    "received": "받은 시각",
    "event": "발생 시각",
    "visited": "방문 시각",
    "run": "실행 시각",
    "created": "만든 시각",
    "modified": "수정 시각",
    "accessed": "접근 시각",
    "last-written": "마지막 기록 시각",
}
_HOST_FILE_TIME = ("host_timestamps.mtime", "대상 파일의 수정 시각")
_FILE_TIMES = (("fs_created_at", "만든 시각"), ("fs_accessed_at", "마지막 접근 시각"), ("fs_changed_at", "파일 정보 변경 시각"))
_INDICATOR_KINDS = {"url": "URL", "domain": "도메인", "ip": "IP 주소", "ipv4": "IP 주소", "ipv6": "IP 주소", "email": "이메일 주소"}
_MODIFIED_BASIS = {"filesystem": "증거의 파일시스템에 기록된 값", "listing": "증거 이미지의 파일 목록에 기록된 값"}
_COPY_TIME = "분석한 사본의 수정 시각"
_COPY_TIME_NOTE = "복사할 때 바뀌었을 수 있어 증거에 기록된 시각으로 볼 수 없음"
_FOLDER_HASH = "없음(폴더 기록이라 해시를 계산할 내용이 없음)"
_UNHASHED = {
    UNHASHED_NOT_RECOVERED: "없음(삭제된 파일이며 내용을 복구하지 못해 해시를 계산할 내용이 없음)",
    UNHASHED_LOCKED: "없음(보고서를 만들 때 파일을 열지 못함. 다른 프로그램이 쓰는 중이거나 권한이 없음)",
    UNHASHED_READ_ERROR: "없음(보고서를 만들 때 파일을 끝까지 읽지 못함)",
}
_CUT_COPY = "내용을 끝까지 꺼내지 못한 사본의 값이며 원본의 해시가 아님"
_ZEROED = "이미지에서 읽지 못한 부분이 이 파일에 있어 사본의 그 자리는 0으로 채워져 있음. 원본의 해시와 다를 수 있음"
_UNITS = (("_seconds", "초"), ("_minutes", "분"), ("_micros", "µs"), ("_ms", "밀리초"))


@dataclass(slots=True)
class ReportItem:
    """One included item. Texts are encoded Markdown, except ``title`` and ``tags``."""

    citation: str
    title: str
    place: str
    kind: str = ""
    time_label: str = ""
    time: object = None
    time_zone: object = None
    time_note: str = ""
    copy_time: bool = False
    state: str = ""
    deleted: bool = False
    name_only: bool = False
    """A deleted file of which no content was recovered: only its record is there."""
    recovered_record: bool = False
    size: object = None
    details: list[tuple[str, str]] = field(default_factory=list)
    excerpt: str = ""
    picture: bytes | None = None
    status: str = ""
    judged: bool = False
    reviewer: str = ""
    reviewed_at: str = ""
    note: str = ""
    quotes: list[str] = field(default_factory=list)
    tags: tuple[str, ...] = ()
    hashes: Mapping[str, object] = field(default_factory=dict)
    hash_note: str = ""
    file_warning: str = ""
    unverified: bool = False
    """No earlier digest of this file exists, and nothing says that it changed."""
    hash_limits: tuple[str, ...] = ()
    """Why the hash is missing, or why it is not that of the original file."""
    file_place: str = ""
    step: str = ""
    command: str = ""
    entry: Mapping[str, object] = field(default_factory=dict)
    row: Mapping[str, object] = field(default_factory=dict)
    file_info: Mapping[str, object] = field(default_factory=dict)
    """What the list beside the report says about the original file (``reported_files``)."""
    file_listed: bool = False
    """Whether that comes from the file list of the run."""

    @property
    def sort_key(self) -> tuple[bool, str]:
        """In time order; an item without an instant of the evidence comes after the others."""
        moment = None if self.copy_time else instant(self.time, self.time_zone)
        return moment is None, moment.isoformat() if moment else str(self.time or "")


def included_items(manifest: Mapping[str, object], run_summary: Mapping[str, object], *, pictures: bool = False) -> list[ReportItem]:
    """The items of a submission manifest, in the order the report numbers them.

    Tagged items are grouped by their first tag, the groups and the items in each by time."""
    display = EvidenceDisplay.for_run(run_summary)
    cache: dict[str, object] = {"zeroed files": zeroed_files(run_summary)}
    recorded_times = bool(mapping(run_summary.get("source")).get("file_times"))
    items = sorted((_item(row, display, cache, pictures=pictures, recorded_times=recorded_times) for row in rows(manifest.get("items"))), key=lambda item: item.sort_key)
    groups: dict[str, list[ReportItem]] = {}
    for item in items:
        groups.setdefault(item.tags[0] if item.tags else "", []).append(item)
    untagged = groups.pop("", [])
    return [item for group in (*groups.values(), untagged) for item in group]


def _item(entry: Mapping[str, object], display: EvidenceDisplay, cache: dict[str, object], *, pictures: bool, recorded_times: bool) -> ReportItem:
    evidence, snapshot = mapping(entry.get("evidence")), mapping(entry.get("snapshot"))
    review, reference = mapping(entry.get("review")), mapping(entry.get("reference"))
    row = mapping(cited_row(reference, cache)) if reference else {}
    command = str(reference.get("command") or "files")
    stored = str(evidence.get("path") or entry.get("path") or "")
    subject = str(evidence.get("item_path") or stored)
    located = display.locate(subject)
    note, quotes = _note_parts(str(entry.get("note") or ""))
    judged = review.get("status") not in (None, "", "unreviewed")
    item = ReportItem(
        citation=str(entry.get("bookmark_id") or ""),
        title=located.name if located else str(evidence.get("name") or file_name(subject)),
        place=_place(located, subject),
        size=evidence.get("size"),
        status=label(REVIEW_LABELS, review["status"]) if judged else "판정 기록 없음",
        judged=judged,
        reviewer=str(mapping(reference.get("case_db")).get("reviewer") or ""),
        reviewed_at=str(review.get("reviewed_at") or ""),
        note=markdown_lines(note),
        quotes=quotes,
        tags=tuple(str(tag) for tag in entry.get("tags") or () if tag),  # type: ignore[union-attr]
        hashes=mapping(evidence.get("hashes")) or {"sha256": entry.get("sha256") or ""},
        file_place=_place(located if evidence.get("item_path") and display.locate(stored) is None else display.locate(stored), stored),
        step=_step_of(command, reference),
        command=command,
        entry=entry,
        row=row,
    )
    if command in ("files", "docs"):
        _fill_file(item, row, evidence, stored)
        check = mapping(reference.get("file_verification"))
        item.file_warning = _file_warning(check, item)
        item.unverified = check.get("status") == "unknown" and not item.file_warning
    elif command == "indicators":
        _fill_indicator(item, row, entry)
        item.hash_note = f"이 지표가 나온 파일 {markdown_code(display.name(stored) or file_name(stored))}의 해시"
    else:
        _fill_record(item, row, command, display, subject, recorded_times=recorded_times)
        item.hash_note = _holder_note(str(evidence.get("item_path") or ""), stored, display)
        if command == "compare":
            item.kind, item.hash_note = "파일 비교", ""
        if evidence.get("entry_type") == "folder":
            item.hash_note = _FOLDER_HASH
            _mark_folder_copy_time(item, row)
        recorded = comparison_text(event_text(entry.get("summary")))
        if not item.details and recorded and recorded != item.title:
            item.details.append(("내용", markdown_text(_shortened(recorded, VALUE_LIMIT))))
    item.name_only = evidence.get("unhashed_reason") == UNHASHED_NOT_RECOVERED
    if located and located.recovered and not item.deleted:
        item.deleted = True
        item.state = "삭제된 파일의 기록이며 내용은 복구하지 못함" if item.name_only else "삭제된 파일에서 복구한 사본 안의 기록"
    if not item.time and snapshot.get("timestamp"):
        item.time = source_row_time(row) or snapshot["timestamp"]
        item.time_label = (_event_time_label(row) if command == "timeline" else "") or "기록 시각"
        item.time_zone = source_row_zone(row) or snapshot.get("time_zone")
        details = mapping(row.get("details"))
        if any(details[key] == item.time and is_copy_time(details, key) for key in TIMESTAMP_KEYS if key in details):
            _mark_copy_time(item)
    _add_record_state(item, str(snapshot.get("record_state") or entry.get("record_state") or ""))
    item.hash_limits = tuple(_hash_limits(item, evidence, row if command == "files" else {}, display.locate(stored), cache))
    if pictures and Path(stored).suffix.lower() in PICTURE_SUFFIXES and not evidence.get("item_path"):
        item.picture = report_picture(Path(stored), PICTURE_SIZE)
    return item


def _hash_limits(
    item: ReportItem, evidence: Mapping[str, object], row: Mapping[str, object], located: EvidencePath | None, cache: Mapping[str, object]
) -> Iterator[str]:
    if reason := _UNHASHED.get(str(evidence.get("unhashed_reason") or "")):
        yield reason
    elif item.hashes.get("sha256"):
        if mapping(row.get("recovery")).get("content_status"):
            yield _CUT_COPY
        if located and located.path.replace("\\", "/").strip("/").casefold() in cache["zeroed files"]:  # type: ignore[operator]
            yield _ZEROED


def _mark_folder_copy_time(item: ReportItem, row: Mapping[str, object]) -> None:
    # WHY: runs made before the rows of app folders had a ``timestamp_kind`` recorded the time the folder was extracted.
    if item.time and row.get("artifact_type") == "uwp-package" and not mapping(row.get("details")).get("timestamp_kind"):
        _mark_copy_time(item)


def _mark_copy_time(item: ReportItem) -> None:
    item.time_label, item.time_note, item.copy_time = _COPY_TIME, _COPY_TIME_NOTE, True


def _step_of(command: str, reference: Mapping[str, object]) -> str:
    name = file_name(reference.get("file"))
    prefix = "rapidtriage-artifacts-"
    return f"artifacts-{name.removeprefix(prefix).removesuffix('.json')}" if name.startswith(prefix) else command


def _place(located: EvidencePath | None, stored: str) -> str:
    """The evidence and the path inside it; a path outside the evidence as it is."""
    if located is None:
        return markdown_code(stored)
    parts = (located.evidence, located.path, located.member)
    return EVIDENCE_SEPARATOR.join(markdown_code(part) for part in parts if part)


def _add_record_state(item: ReportItem, state: str) -> None:
    if state == "live":
        item.state = "활성 기록"
    elif state:
        item.recovered_record = True
        item.state = "지워졌거나 비활성인 영역에서 복원한 후보 기록이며 활성 기록이 아님"


def _holder_note(item_path: str, stored: str, display: EvidenceDisplay) -> str:
    if item_path and ARCHIVED_SOURCE_SEPARATOR not in item_path:
        return "이 항목의 내용만 따로 추출한 파일의 해시"
    return f"이 기록이 들어 있는 파일 {markdown_code(display.name(stored) or file_name(stored))}의 해시"


_READ_AGAIN = "발췌와 판정은 처리·검토 당시의 내용을 따른 것이므로, 현재 파일에 적용하려면 다시 검토해야 합니다."


def _file_warning(check: Mapping[str, object], item: ReportItem) -> str:
    """What differs between the file the examiner worked on and the file now; empty when nothing is known to differ."""
    status, prior = check.get("status"), check.get("reviewed")
    current = check.get("current") or item.hashes.get("sha256")
    recorded_size = check.get("recorded_size")
    sizes = ""
    if isinstance(recorded_size, int) and isinstance(item.size, int) and recorded_size != item.size:
        sizes = f"(처리할 때 {recorded_size:,}바이트, 현재 {item.size:,}바이트)"
    if status == "changed" and prior and prior != current:
        algorithm = {"sha1": "SHA-1", "md5": "MD5"}.get(str(check.get("algorithm")), "SHA-256")
        return LINE_BREAK.join((
            f"경고 — 파일이 바뀌었습니다{sizes}. {_READ_AGAIN}",
            f"처리 또는 검토 때 기록한 {algorithm} {markdown_code(prior)}",
            f"현재 {algorithm} {markdown_code(current) if current else '계산하지 못함'}",
        ))
    if status == "changed":
        known = "검토할 때 계산한 해시는 현재 해시와 같으며, 처리할 때의 해시 기록은 없습니다." if prior else "이전 해시 기록은 없습니다."
        return f"경고 — 처리한 뒤 파일이 바뀌었습니다{sizes}. {known} {_READ_AGAIN}"
    if status == "unknown" and check.get("modified_differs"):
        same = "내용은 검토할 때 계산한 해시와 같습니다. " if prior and prior == current else ""
        when = "처리와 검토 사이에 내용이" if same else "내용이"
        return f"주의 — 처리한 뒤 파일의 수정 시각이 달라졌습니다. {same}처리할 때의 해시 기록이 없어 {when} 바뀌었는지는 확인하지 못했습니다."
    return ""


def _fill_file(item: ReportItem, row: Mapping[str, object], evidence: Mapping[str, object], stored: str) -> None:
    deleted = mapping(evidence.get("deleted_file"))
    item.deleted = bool(deleted)
    original = str(deleted.get("original_path") or "")
    if original:
        item.title = file_name(original)
        if EVIDENCE_SEPARATOR not in item.place:
            item.place = markdown_code("\\" + original.replace("/", "\\"))
    suffix = Path(item.title or stored).suffix.lower()
    category = next((CATEGORY_LABELS[name] for name in row.get("categories") or () if name in CATEGORY_LABELS), "")  # type: ignore[union-attr]
    what = category if category.endswith("파일") else f"{category} 파일".strip()
    item.kind = markdown_text(f"{what}({suffix})" if suffix else what)
    if deleted:
        limits = " ".join(str(limit).removeprefix("삭제된 파일입니다. ") for limit in deleted.get("limits") or ())  # type: ignore[union-attr]
        lost = evidence.get("unhashed_reason") == UNHASHED_NOT_RECOVERED
        found = "삭제된 파일이며 복구한 사본이 없습니다." if lost else "삭제된 파일이며 복구한 사본을 분석했습니다."
        item.state = markdown_text(f"{found} {limits}".strip())
    elif not _mark_recycled(item, stored, str(evidence.get("item_path") or "")) and row.get("is_deleted") is False:
        item.state = "삭제되지 않은 파일"
    _fill_file_time(item, row, evidence)
    zone = row.get("fs_timezone") or evidence.get("original_modified_at_timezone")
    item.details += [(name, time_cell(row[key], zone)) for key, name in _FILE_TIMES if row.get(key)]
    if row.get("matched_keywords"):
        item.details.append(("일치한 검색어", markdown_text(", ".join(map(str, row["matched_keywords"])))))  # type: ignore[call-overload]
    item.excerpt = _excerpt(row)


def _mark_recycled(item: ReportItem, stored: str, item_path: str = "") -> bool:
    """Name a file of the Recycle Bin after its old place, as the ``$I`` file beside its ``$R`` file records it.

    ``item_path`` names a document inside it, which keeps its own name."""
    path = Path(stored)
    held = next((part for part in (path, *path.parents) if part.name.upper().startswith("$R") and part.parent.parent.name.lower() == "$recycle.bin"), None)
    if held is None:
        return False
    record: Mapping[str, object] = {}
    with suppress(OSError):
        if (index := held.with_name(f"$I{held.name[2:]}")).is_file():
            record = parse_recycle_bin_i_file(index)
    original = str(record.get("original_path") or "")
    item.state = "삭제하여 휴지통에 있던 파일"
    if not original:
        item.state += "이며 원래 이름을 적은 기록($I)은 읽지 못함"
        return True
    inside = "".join(f"\\{part}" for part in path.relative_to(held).parts)
    member = bool(item_path) and item_path != stored
    if not member:
        item.title = file_name(original + inside)
    item.details.append(("담고 있는 파일의 원래 위치" if member else "원래 위치", markdown_code(original + inside)))
    recorded = record.get("deleted_file_size")
    with suppress(OSError):
        if isinstance(recorded, int) and held.is_file() and held.stat().st_size != recorded:
            item.state += f". 휴지통 기록의 크기({recorded:,}바이트)와 파일의 크기가 달라 내용이 원래와 다를 수 있음"
    if record.get("deleted_at"):
        item.details.append(("휴지통에 넣은 시각", time_cell(record["deleted_at"], None)))
    return True


def _fill_file_time(item: ReportItem, row: Mapping[str, object], evidence: Mapping[str, object]) -> None:
    original = evidence.get("original_modified_at") or row.get("fs_modified_at")
    if original:
        item.time_label, item.time = "파일 수정 시각", original
        item.time_zone = evidence.get("original_modified_at_timezone") or row.get("fs_timezone")
        item.time_note = _MODIFIED_BASIS.get(str(evidence.get("original_modified_at_origin") or ""), "")
    elif evidence.get("modified_at"):
        item.time_label, item.time = "파일 수정 시각", evidence["modified_at"]
        if evidence.get("modified_at_subject") != "original-filesystem":
            _mark_copy_time(item)


def _fill_indicator(item: ReportItem, row: Mapping[str, object], entry: Mapping[str, object]) -> None:
    kind = str(row.get("type") or "")
    item.kind = markdown_text(f"지표 후보({_INDICATOR_KINDS.get(kind, kind.upper() or '종류 기록 없음')})")
    item.title = str(row.get("value") or event_text(entry.get("summary")))


def record_item(
    row: Mapping[str, object], step: str, command: str = "", *, recorded_times: bool = False, catalog: Catalog | None = None,
    shown: Callable[[str], str] = str,
) -> ReportItem:
    """A row outside a report with the title, the kind and the time the report would give it. ``catalog``: read once for many rows.

    ``shown``: how the title is written, before it is shortened."""
    item = ReportItem(citation="", title="", place="", step=step)
    if command == "indicators":
        _fill_indicator(item, row, {})
    else:
        _fill_record(item, row, command, EvidenceDisplay("", ()), "", recorded_times=recorded_times, catalog=catalog, shown=shown)
    return item


def record_heading(row: Mapping[str, object], kind: str) -> tuple[str, str]:
    """``(title, time of the event)`` of an artifact row as the report prints them; empty when the row has none."""
    item = record_item(row, f"artifacts-{kind}")
    own_time = isinstance(item.time, str) and item.time_label != _HOST_FILE_TIME[1]
    return item.title, str(item.time) if own_time else ""


def _fill_record(
    item: ReportItem, row: Mapping[str, object], command: str, display: EvidenceDisplay, subject: str,
    *, recorded_times: bool = False, catalog: Catalog | None = None, shown: Callable[[str], str] = str,
) -> None:
    """``recorded_times``: a file time in the row is the one the evidence records, unless the row says that it is the copy's."""
    fields = {**{key: value for key, value in row.items() if key not in ("details", "artifact_record")}, **mapping(row.get("details"))}
    catalog = catalog or load_catalog()
    family_id = catalog.family_for(str(fields.get("artifact_type") or ""), item.step.removeprefix("artifacts-"))
    family = next((entry for entry in catalog.families if entry["id"] == family_id), None)
    item.kind = markdown_text(family["label"]) if family else ("타임라인 사건" if command == "timeline" else "수집한 기록")
    title = next((str(fields[key]) for key in _TITLE_KEYS if isinstance(fields.get(key), str) and fields[key].strip()), "")
    target = next((str(fields[key]) for key in _TARGET_KEYS if isinstance(fields.get(key), str) and fields[key].strip()), "")
    if fields.get("artifact_type") in _NAMED_BY_TARGET or not title:
        title = file_name(target) or title
    if title:
        item.title = _shortened(shown(title), 120)
    columns = _columns(family)
    if command == "timeline" and (named := _event_time_label(row)):
        # WHY: timestamp: an event is one time of its record; the record's first time column can be another one.
        item.time, item.time_label, item.time_zone = source_row_time(row), named, _zone_of(row, "timestamp")
        if is_copy_time(fields, "timestamp"):
            _mark_copy_time(item)
    for name, column, value in _present(fields, columns):
        if command == "timeline" and item.time and name == "timestamp":
            continue
        if column.get("format") == "time":
            shown, zone = _time_label(column, name, family), _zone_of(row, name)
            if recorded_times and not is_copy_time(fields, name):
                # WHY: timestamp: the heading of a list stands for rows of folders and images; this one row has the time the evidence records.
                shown = shown.replace("(사본 기준)", "").replace("(사본 기준, ", "(")
            if value == row.get("timestamp"):
                value = source_row_time(row)  # WHY: the timeline orders a recorded day at its midnight, which is no time of the evidence.
            if not item.time and time_lines(value) and not isinstance(value, list):
                item.time, item.time_label, item.time_zone = value, shown, zone
                if is_copy_time(fields, name):
                    _mark_copy_time(item)
                continue
            values = value if isinstance(value, list) else [value]
            cell = LINE_BREAK.join(time_cell(moment, zone) for moment in values[:8])
            if cell and is_copy_time(fields, name):
                cell += " (사본)"
        else:
            shown = str(column["label"])
            cell = _value_cell(value, column, display, subject)
            if name == "attachment_count" and str(value).isdecimal():
                if str((family or {}).get("id")) == "email" and int(str(value)) == 0:
                    continue
                listed = fields.get("attachments")
                if isinstance(listed, list) and 0 < len(listed) <= LIST_LIMIT and str(len(listed)) == str(value):
                    if all(_value_cell(part, column, display, subject) for part in listed):
                        continue
                cell += "개"
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                cell += next((unit for suffix, unit in _UNITS if name.endswith(suffix)), "")
        if cell:
            item.details.append((markdown_text(shown), cell))
    if "original_path_in_evidence" in fields:
        kind = "폴더" if fields.get("original_path_kind") == "folder" else "파일"
        item.details.append((f"원래 경로의 {kind}", markdown_text(_original_path_state(fields, kind))))
    if fields.get("recycle_body_note_ko"):
        item.details.append(("$R 설명", markdown_text(f"{fields['recycle_body_note_ko']}.")))
    for note in (fields.get("message_incomplete_note_ko"), fields.get("incomplete_note_ko")):
        if note:
            item.details.append(("확인할 점", markdown_text(note)))
    if not item.time:
        path, shown = _HOST_FILE_TIME
        item.time, item.time_label = _field(fields, path), shown
    if command == "timeline" and fields.get("summary"):
        item.details.insert(0, ("내용", markdown_text(_shortened(event_text(fields["summary"]), VALUE_LIMIT))))
    item.excerpt = _excerpt(fields)


_DOWNLOAD_KINDS = {"started": "download-start", "start": "download-start", "ended": "download-end", "end": "download-end"}


def _event_time_label(row: Mapping[str, object]) -> str:
    """What the time of a timeline event is of, by the kinds the event records."""
    kinds = row.get("labels") or [row.get("timestamp_kind")]
    if "download" in str(row.get("event_type") or ""):
        kinds = [_DOWNLOAD_KINDS.get(str(kind), kind) for kind in kinds]  # type: ignore[union-attr]
    named = list(dict.fromkeys(filter(None, (time_kind_label(str(kind or "")) for kind in kinds))))  # type: ignore[union-attr]
    shown = ", ".join(named)
    return shown if not shown or _BARE_TIME in shown else f"{shown} {_BARE_TIME}"


def _original_path_state(fields: Mapping[str, object], kind: str) -> str:
    """Whether a file is at the original path of an item whose Recycle Bin entry was itself deleted, by emptying or by restoring."""
    present, note = fields["original_path_in_evidence"], str(fields.get("presence_note_ko") or "")
    if present:
        return f"지금 증거에 있습니다. 휴지통에서 복원했거나 같은 이름으로 다시 만든 {kind}일 수 있습니다."
    if present is None:
        return f"있는지 확인하지 못했습니다. {f'사유: {note}. ' if note else ''}휴지통에서 복원했을 수도 있습니다."
    return note or "지금 증거에 없습니다."


def _zone_of(row: Mapping[str, object], name: str) -> object:
    """What the record says about the zone of its time ``name``; the fields of one record can differ."""
    details = mapping(row.get("details"))
    if _field(details, name) in (None, ""):
        return row.get("timezone")
    stated = details.get("timezone")
    return field_time_zone(str(row.get("artifact_type") or ""), details, name) or (stated if isinstance(stated, str) else None)


def _columns(family: Mapping[str, object] | None) -> list[Mapping[str, object]]:
    if family is None:
        return []
    extra = [column for column in rows(family.get("aux_columns")) if column.get("semantic") in _ALWAYS_SHOWN]
    return [*rows(family.get("core_columns")), *extra]


def _present(fields: Mapping[str, object], columns: Sequence[Mapping[str, object]]) -> Iterator[tuple[str, Mapping[str, object], object]]:
    """``(field, column, value)`` of every column the record has a value for; one field is shown once."""
    used: set[str] = set()
    own = {str(column["key"]) for column in columns}
    for column in columns:
        for name in (str(column["key"]), *(str(alias) for alias in column.get("aliases") or ())):  # type: ignore[union-attr]
            if name != column["key"] and name in own:
                continue
            value = _field(fields, name)
            if value in (None, "", [], {}) or name in used or name in _EXCERPT_KEYS:
                continue
            used.add(name)
            yield name, column, value
            break


def _field(fields: Mapping[str, object], path: str) -> object:
    value: object = fields
    for part in path.split("."):
        if isinstance(value, Mapping):
            value = value.get(part)
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return None
    return value


def _time_label(column: Mapping[str, object], name: str, family: Mapping[str, object] | None) -> str:
    """What the time is of: the column's own name, or the kind of time when that says only ``시각``."""
    known = [*rows((family or {}).get("core_columns")), *rows((family or {}).get("aux_columns"))]
    own = next((entry for entry in known if entry["key"] == name), column)
    shown = str(own["label"])
    if shown == _BARE_TIME:
        return _TIME_KINDS.get(str(column.get("ts_kind") or ""), "기록 시각")
    return shown if _BARE_TIME in shown else f"{shown} 시각"


def _value_cell(value: object, column: Mapping[str, object], display: EvidenceDisplay, subject: str) -> str:
    """One catalogue value as an encoded cell; empty for a nested object that has no name of its own."""
    named = mapping(column.get("value_labels")).get(str(value).lower() if isinstance(value, bool) else str(value))
    if named:
        return markdown_text(named)
    if isinstance(value, bool):
        return "예" if value else "아니요"
    if isinstance(value, list):
        cells = [_value_cell(part, column, display, subject) for part in value[:LIST_LIMIT]]
        more = f"{LINE_BREAK}외 {len(value) - LIST_LIMIT:,}개" if len(value) > LIST_LIMIT else ""
        return LINE_BREAK.join(cell for cell in cells if cell) + more
    if isinstance(value, Mapping):
        name = next((str(value[key]) for key in ("filename", "name", "display_name", "address", "path") if value.get(key)), "")
        size = size_text(value.get("size"))
        cut = ", 일부만 남음" if value.get("incomplete") else ""
        return markdown_code(name) + (f" ({size}{cut})" if size else "") if name else ""
    return _scalar_cell(value, str(column.get("format") or ""), display, subject)


def _scalar_cell(value: object, kind: str, display: EvidenceDisplay, subject: str) -> str:
    if isinstance(value, int):
        return size_text(value) if kind == "bytes" else f"{value:,}"
    if kind == "path":
        if str(value) == subject:
            return ""
        located = display.locate(str(value))
        shown = EVIDENCE_SEPARATOR.join(part for part in (located.path, located.member) if part) if located else str(value)
        return markdown_code(shown)
    text = _shortened(str(value), VALUE_LIMIT)
    return markdown_code(text) if kind in ("mono", "url", "hex", "sid") else markdown_lines(text)


def _excerpt(fields: Mapping[str, object]) -> str:
    text = next((str(fields[key]) for key in _EXCERPT_KEYS if isinstance(fields.get(key), str) and str(fields[key]).strip()), "")
    return markdown_lines(_shortened(text, EXCERPT_LIMIT))


def _shortened(text: str, limit: int) -> str:
    """``text`` with its secrets masked, cut at ``limit``."""
    text = mask_shown_text(Path(), text).strip()
    return text if len(text) <= limit else f"{text[:limit].rstrip()}… (이하 생략)"


_HIT = re.compile(r"^(?P<where>current-file|docs-index) hit:\s*(?P<citation>.+)$", re.IGNORECASE)
_HIT_PLACES = {"docs-index": "문서 색인", "current-file": "원본 파일"}
_HIT_FIELDS = (
    ("snippet:", "원문 일부"),
    ("structured citation:", "상세 인용"),
    ("source locator:", "원본 위치"),
    ("matched terms:", "일치한 검색어"),
    ("result hash:", "결과 해시"),
    ("review hint:", "확인할 점"),
)


def _note_parts(note: str) -> tuple[str, list[str]]:
    """The examiner's own words, and each search hit the console copied into the note as one encoded cell."""
    own: list[str] = []
    quotes: list[list[str]] = []
    for line in note.splitlines():
        text = line.strip()
        hit = _HIT.match(text)
        if hit:
            quotes.append([f"{markdown_text(hit['citation'])} ({_HIT_PLACES[hit['where'].lower()]})"])
            continue
        known = next(((prefix, name) for prefix, name in _HIT_FIELDS if text.lower().startswith(prefix)), None)
        if quotes and known:
            value = re.sub(r"\s+", " ", text[len(known[0]) :]).strip()
            quotes[-1].append(f"{known[1]}: {markdown_text(_shortened(value, 360))}")
        else:
            own.append(line)
    return "\n".join(own).strip(), [LINE_BREAK.join(quote) for quote in quotes]
