"""Export of every artifact of a run into one streamed Excel workbook plus a hash manifest.

Cover sheet (표지) + one worksheet per artifact type present in the run, streamed with
``openpyxl``'s write-only mode so memory stays flat regardless of row count (the
``build_artifact_export_workbook`` docstring below has the measured throughput). A CSV
manifest ("생성된 전자정보.csv") lists every produced file with its size and MD5/SHA-1/SHA-256,
mirroring the hash-manifest shape ``core.submission.build_submission_manifest`` already uses
for the case report / reviewer bundle exports.
"""

from __future__ import annotations

import csv
import hashlib
import math
import os
import re
import uuid
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING

from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.cell.cell import ERROR_CODES, ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Font

from .. import __version__
from .evidence_display import EVIDENCE_SEPARATOR, EvidenceDisplay
from .evidence_text import (
    INVALID_UNICODE_FIELD,
    PLAIN_ERRORS,
    json_text,
    plain_text,
)
from .hash_cache import compute_hashes_fresh
from .task_labels import TASK_LABELS

if TYPE_CHECKING:
    from openpyxl.worksheet._write_only import WriteOnlyWorksheet
    from openpyxl.worksheet.worksheet import Worksheet

__all__ = [
    "ARTIFACT_EXPORT_MANIFEST_NAME",
    "CONTROL_CHARS_COVER_KEY",
    "COVER_SHEET_NAME",
    "CUT_TEXT_COVER_KEY",
    "MAX_SHEET_DATA_ROWS",
    "ArtifactTypeSource",
    "artifact_export_is_whole",
    "artifact_type_label",
    "build_artifact_export_workbook",
    "build_cover_fields",
    "distinct_headers",
    "evidence_side_text",
    "infer_header_pairs",
    "listed_export",
    "rows_with_detail_columns",
    "rows_with_evidence_paths",
    "unique_sheet_title",
    "with_evidence_paths",
    "with_shortened_marks",
    "write_artifact_export_manifest",
    "xlsx_cell_value",
]

COVER_SHEET_NAME = "표지"
ARTIFACT_EXPORT_MANIFEST_NAME = "생성된 전자정보.csv"
# WHY: the .xlsx format's hard per-sheet row limit (openpyxl raises past it) minus the title and header rows this export always writes.
MAX_SHEET_ROWS = 1_048_576
MAX_SHEET_DATA_ROWS = MAX_SHEET_ROWS - 2
# WHY: the .xlsx format refuses a sheet title over 31 characters (openpyxl raises InvalidSheetNameException past it).
EXCEL_SHEET_NAME_MAX = 31
# WHY: a spreadsheet number holds 15 decimal digits, so a longer evidence ID (file reference, SteamID, FILETIME ticks) is written as text.
EXCEL_EXACT_INTEGER_MAX = 999_999_999_999_999
# WHY: format: a sheet has 16,384 columns, and an event log names its own fields (thousands of names over a whole log), so
# the details most rows have get a column each and the others stay together in one cell.
MAX_DETAIL_COLUMNS = 256
_INVALID_SHEET_CHARS = frozenset("[]:*?/\\")
CONTROL_CHARS_COVER_KEY = "제어 문자 제거"
CUT_TEXT_COVER_KEY = "긴 글자 잘림"
# WHY: the .xlsx format holds 32,767 UTF-16 units per cell (openpyxl cuts there without a word), so longer evidence text is cut with a visible mark.
EXCEL_CELL_TEXT_MAX = 32_767
# WHY: the format (ECMA-376 ST_Xstring) reads "_x0041_" in a cell as "A" and XML turns CR into LF, so evidence text
# with either is escaped as _xHHHH_; a lone surrogate has no escape and is shown as in every plain text (evidence_text).
_XSTRING_ESCAPES = re.compile("[\r\ud800-\udfff\ufffe\uffff]|_(?=x[0-9A-Fa-f]{4}_)")

# WHY: mirrors frontend/src/features/filters/typeLabels.ts's artifact type overrides so a sheet name matches the console's own label for the same artifact type.
KOREAN_TYPE_LABELS: Mapping[str, str] = {
    "browser-history-visit": "방문 URL",
    "browser-download": "다운로드 기록",
    "browser-cookie": "쿠키",
    "browser-autofill": "자동완성",
    "browser-bookmark": "북마크",
    "email-message": "이메일",
    "windows-event-log-record": "Windows 이벤트 로그",
    "windows-registry-value": "레지스트리 값",
    "windows-prefetch": "프리페치",
    "amcache-entry": "Amcache 항목",
    "shimcache-entry": "ShimCache 항목",
    "windows-filesystem-usn": "USN 저널 레코드",
    "startup-item": "시작 프로그램 항목",
    "file-record": "파일 목록",
}


def artifact_type_label(type_id: str) -> str:
    """Korean sheet label for ``type_id``: the console's catalog entry, else a readable fallback."""
    label = KOREAN_TYPE_LABELS.get(type_id)
    if label:
        return label
    if type_id in TASK_LABELS:
        return TASK_LABELS[type_id]
    # WHY: an unseeded artifact type id must still get a legible sheet title (humanized) instead of the export failing.
    return type_id.replace("-", " ").replace("_", " ").strip() or type_id


def _sanitize_sheet_label(label: str) -> str:
    cleaned = "".join(ch for ch in label if ch not in _INVALID_SHEET_CHARS).strip()
    return cleaned or "유형"


def unique_sheet_title(label: str, used: set[str]) -> str:
    """``label`` truncated to Excel's 31-char limit, suffixed ``(2)``, ``(3)``... on collision."""
    base = _sanitize_sheet_label(label)[:EXCEL_SHEET_NAME_MAX]
    if base not in used:
        used.add(base)
        return base
    counter = 2
    while True:
        suffix = f" ({counter})"
        candidate = base[: EXCEL_SHEET_NAME_MAX - len(suffix)] + suffix
        if candidate not in used:
            used.add(candidate)
            return candidate
        counter += 1


def _is_exact_xlsx_number(value: float) -> bool:
    """Whether a numeric cell keeps ``value``: openpyxl writes 16 significant digits and Excel shows 15."""
    if isinstance(value, float) and (not math.isfinite(value) or float(f"{value:.16g}") != value):
        return False
    return abs(value) <= EXCEL_EXACT_INTEGER_MAX


def _xstring_escape(match: re.Match[str]) -> str:
    char = match[0]
    if "\ud800" <= char <= "\udfff":
        return plain_text(char)
    return f"_x{ord(char):04X}_"


def _cell_text(text: str) -> tuple[str, bool]:
    """``(stored text, whether it was cut)`` of one cell: escaped, within Excel's length limit."""
    stored = _XSTRING_ESCAPES.sub(_xstring_escape, text)
    if len(stored) <= EXCEL_CELL_TEXT_MAX // 2 or _stored_length(stored) <= EXCEL_CELL_TEXT_MAX:
        return stored, False
    mark = f"…[셀 글자 수 한도로 잘림, 전체 {len(text)}자]"
    room = EXCEL_CELL_TEXT_MAX - len(mark)
    kept = text[:room]
    while (excess := _stored_length(stored := _XSTRING_ESCAPES.sub(_xstring_escape, kept)) - room) > 0:
        # WHY: one character of the text takes at most 7 units in the stored format ("_x000D_").
        kept = kept[: -max(1, excess // 7)]
    return stored + mark, True


def _stored_length(text: str) -> int:
    return len(text) + sum(1 for char in text if char > "\uffff")


def xlsx_cell_value(
    sheet: WriteOnlyWorksheet | Worksheet, value: object, altered: Counter[str], cut: Counter[str]
) -> object:
    """``value`` as a cell of ``sheet`` that Excel shows unchanged and never runs as a formula.

    ``altered`` and ``cut`` count, by sheet title, the cells that lost control characters or the end of a long text."""
    if value is None or isinstance(value, bool) or (isinstance(value, (int, float)) and _is_exact_xlsx_number(value)):
        return value
    text = value if isinstance(value, str) else str(value)
    if text.isprintable() and len(text) <= EXCEL_CELL_TEXT_MAX // 2 and "_x" not in text:
        # WHY: format: printable text without "_x" holds nothing the .xlsx format cannot store; almost every evidence value is such a text.
        return text if not text.startswith("=") and text not in ERROR_CODES else _inert_cell(sheet, text)
    # WHY: openpyxl raises IllegalCharacterError on control characters a forensic parser can legitimately recover (e.g. a NUL-padded registry string); each altered cell is counted so the cover discloses the changed evidence text.
    text, removed = ILLEGAL_CHARACTERS_RE.subn("", text)
    if removed:
        altered[sheet.title] += 1
    text, was_cut = _cell_text(text)
    if was_cut:
        cut[sheet.title] += 1
    return text if not text.startswith("=") and text not in ERROR_CODES else _inert_cell(sheet, text)


def _inert_cell(sheet: WriteOnlyWorksheet | Worksheet, text: str) -> WriteOnlyCell:
    # WHY: openpyxl stores evidence text starting with "=" as a live formula (=HYPERLINK, =WEBSERVICE) and "#N/A"-like text as an error; an inline-string cell keeps the exact characters inert.
    cell = WriteOnlyCell(sheet, text)
    cell.data_type = "s"
    return cell


def _warning_cell(sheet: WriteOnlyWorksheet | Worksheet, text: str) -> WriteOnlyCell:
    cell = WriteOnlyCell(sheet, text)
    cell.font = Font(bold=True, color="C00000")
    return cell


class ArtifactTypeSource:
    """One artifact type's sheet(s) worth of data for :func:`build_artifact_export_workbook`.

    ``rows`` is iterated once (streamed): a JSONL-backed run output's rows are read lazily so a
    multi-hundred-thousand-row type never sits fully in memory. ``row_count`` must be the exact
    total (used for the title's "N건" count and to size sheet continuations).
    """

    __slots__ = ("header_pairs", "row_count", "rows", "type_id", "warned")

    def __init__(
        self,
        type_id: str,
        rows: Iterable[Mapping[str, object]],
        row_count: int,
        header_pairs: Sequence[tuple[str, str]],
        *,
        warned: Mapping[str, str] | None = None,
    ) -> None:
        """``warned``: the text of a field whose cell stands out."""
        self.warned = warned or {}
        self.type_id = type_id
        self.rows = rows
        self.row_count = row_count
        self.header_pairs = header_pairs


def build_cover_fields(
    *,
    run_id: str,
    case_id: str,
    generated_at: str,
    generated_by: str | None,
    total_rows: int,
    time_zone_label: str,
    evidence_name: str,
    evidence_integrity_state: str,
    scope: str = "전체 아티팩트",
) -> dict[str, object]:
    """The 표지 sheet's labeled fields (document number, scope, time basis, tool version...)."""
    document_number = hashlib.sha256(
        f"{case_id or run_id}|{run_id}|{generated_at}".encode("utf-8", "surrogatepass")
    ).hexdigest()[:12].upper()
    return {
        "문서번호": document_number,
        "사건/처리 작업": case_id or run_id,
        "내보낸 시각": generated_at,
        "내보낸 사람": generated_by or "미기재",
        "범위": f"{scope} ({total_rows}건)",
        "시간 기준": (
            f"{time_zone_label}. 시각은 각 행에 기록된 표기 그대로이며, "
            "시간대가 확정되지 않은 현지 시각은 환산하지 않았습니다."
        ),
        "도구 버전": f"rapidtriage {__version__}",
        "증거명": evidence_name or "미기재",
        "무결성 상태": evidence_integrity_state or "미확인",
    }


def _cover_rows(
    sheet: WriteOnlyWorksheet, title: str, cover: Mapping[str, object], altered: Counter[str], cut: Counter[str]
) -> Iterator[list[object]]:
    yield [title]
    for key, value in cover.items():
        yield [key, xlsx_cell_value(sheet, value, altered, cut)]


def _changed_cells_note(changed: Counter[str], what: str) -> str:
    total = sum(changed.values())
    if not total:
        return "없음"
    per_sheet = ", ".join(f"{title} {count}" for title, count in changed.items())
    return f"{total}개 셀 ({per_sheet}): {what} 원래 값은 처리 결과 파일에 그대로 있습니다."


_SHORTENED_MARK = "…[처리할 때 앞부분만 저장함]"
_CUT_FLAG = "_truncated"


def _shortened_fields(row: Mapping[str, object]) -> set[str] | None:
    """The text fields of ``row`` that the collector stored in part, by its ``<name>_truncated`` flags; ``None`` without such a flag."""
    details = row.get(DETAILS_KEY)
    flags = [
        key
        for fields in (row, details)
        if isinstance(fields, Mapping)
        for key, value in fields.items()
        if value is True and str(key).endswith(_CUT_FLAG) and not str(key).endswith("_may_be_truncated")
    ]
    names = [str(key).removesuffix(_CUT_FLAG) for key in flags]
    return {*names, *(f"{name}_preview" for name in names)} if flags else None


def with_shortened_marks(row: Mapping[str, object]) -> Mapping[str, object] | None:
    """``row`` with a mark after each text the collector stored in part; ``None`` when it stored all of them."""
    names = _shortened_fields(row)
    if names is None:
        return None
    texts = {name: text for name in names if isinstance(text := row.get(name), str) and text and not text.endswith(_SHORTENED_MARK)}
    return {**row, **{name: f"{text}{_SHORTENED_MARK}" for name, text in texts.items()}}


def _shortened_note(cut: Counter[str], shortened: Counter[str]) -> str:
    """The cover's word on long texts: those this workbook cut, and those the results already hold only in part."""
    note = _changed_cells_note(cut, f"엑셀 셀 한도({EXCEL_CELL_TEXT_MAX:,}자)를 넘어 앞부분만 넣은 값입니다.")
    if not shortened:
        return note
    per_sheet = ", ".join(f"{title} {count}" for title, count in shortened.items())
    return (
        f"{note if cut else '엑셀에 넣으면서 자른 값은 없습니다.'} 처리할 때 값이나 목록의 일부만 저장한 행이 {sum(shortened.values())}개 있습니다"
        f"({per_sheet}). 이 행의 전체 내용은 처리 결과에도 없으므로 증거 원본에서 확인해야 합니다."
    )


def build_artifact_export_workbook(
    output_path: Path,
    *,
    cover: Mapping[str, object],
    type_sources: Sequence[ArtifactTypeSource],
    progress: Callable[[int], None] | None = None,
    title: str = "전체 아티팩트 내보내기 표지",
) -> dict[str, object]:
    """Stream ``output_path`` as one .xlsx: the 표지 cover sheet, then one worksheet per
    artifact type (further split into "<label> (2)", "<label> (3)"... past
    :data:`MAX_SHEET_DATA_ROWS` rows).

    Uses ``openpyxl.Workbook(write_only=True)``: rows are appended and flushed without ever
    holding the full sheet in memory, so a run with hundreds of thousands of rows across many
    types exports in bounded memory (measured at roughly 7,500 rows/s on this workstation for a
    synthetic 200,000-row run — see ``tests/test_rapidtriage_artifact_export.py``'s timing test).

    Control characters the .xlsx format cannot store are removed from text cells, and text over
    the format's cell limit is cut with a mark; the cover's last rows
    (:data:`CONTROL_CHARS_COVER_KEY`, :data:`CUT_TEXT_COVER_KEY`) and the returned
    ``control_char_cells`` / ``cut_text_cells`` counts (total and per sheet) say how many cells
    were changed that way. ``shortened_rows`` are the rows whose collector already stored a value or
    a list in part (``<name>_truncated``); such a text ends with a mark.
    """
    workbook = Workbook(write_only=True)
    used_titles: set[str] = set()
    altered: Counter[str] = Counter()
    cut: Counter[str] = Counter()
    shortened: Counter[str] = Counter()
    cover_sheet = workbook.create_sheet(unique_sheet_title(COVER_SHEET_NAME, used_titles))
    for row in _cover_rows(cover_sheet, title, cover, altered, cut):
        cover_sheet.append(row)

    sheet_stats: list[dict[str, object]] = []
    total_rows = 0
    for source in type_sources:
        label = artifact_type_label(source.type_id)
        fields = [key for key, _ in source.header_pairs]
        headers = distinct_headers(source.header_pairs)
        row_iter = iter(source.rows)
        remaining = source.row_count
        part = 1
        while remaining > 0:
            this_part_count = min(remaining, MAX_SHEET_DATA_ROWS)
            title = label if part == 1 else f"{label} ({part})"
            sheet = workbook.create_sheet(unique_sheet_title(title, used_titles))
            sheet.append([xlsx_cell_value(sheet, f"{label} ({this_part_count}건)", altered, cut)])
            sheet.append([xlsx_cell_value(sheet, header, altered, cut) for header in headers])
            written = 0
            for row in row_iter:
                marked = with_shortened_marks(row)
                if marked is not None:
                    shortened[sheet.title] += 1
                    row = marked
                cells = [None if (value := row.get(field)) is None else xlsx_cell_value(sheet, value, altered, cut) for field in fields]
                if row.get(INVALID_UNICODE_FIELD) and INVALID_UNICODE_FIELD not in fields:
                    cells.append(INVALID_UNICODE_FIELD)
                for field, text in source.warned.items():
                    if row.get(field) == text:
                        cells[fields.index(field)] = _warning_cell(sheet, text)
                sheet.append(cells)
                written += 1
                total_rows += 1
                if progress is not None and total_rows % 5000 == 0:
                    progress(total_rows)
                if written >= this_part_count:
                    break
            sheet_stats.append(
                {
                    "type": source.type_id,
                    "sheet": sheet.title,
                    "part": part,
                    "rows": written,
                    "control_char_cells": altered[sheet.title],
                    "cut_text_cells": cut[sheet.title],
                    "shortened_rows": shortened[sheet.title],
                }
            )
            remaining -= written
            if written < this_part_count:
                # WHY: defensive only — the source's artifact row stream ran dry before its declared row_count.
                break
            part += 1
        # WHY: a source left before its end keeps its evidence rows' file open while the workbook is saved.
        close = getattr(row_iter, "close", None)
        if close is not None:
            close()

    # WHY: the count is known only after every evidence row streamed; write-only mode still accepts a late row on the earlier cover sheet.
    cover_sheet.append(
        [CONTROL_CHARS_COVER_KEY, _changed_cells_note(altered, "엑셀이 저장할 수 없는 제어 문자(NUL 등)를 지운 값입니다.")]
    )
    cover_sheet.append(
        [CUT_TEXT_COVER_KEY, _shortened_note(cut, shortened)]
    )
    partial = output_path.with_name(f".{output_path.name}.{uuid.uuid4().hex}.part")
    try:
        workbook.save(partial)
        os.replace(partial, output_path)
    finally:
        partial.unlink(missing_ok=True)
    if progress is not None:
        progress(total_rows)
    return {
        "sheets": sheet_stats,
        "total_rows": total_rows,
        "control_char_cells": sum(altered.values()),
        "cut_text_cells": sum(cut.values()),
        "shortened_rows": sum(shortened.values()),
    }


EVIDENCE_PATH_KEY = "_evidence_path"
DETAILS_KEY = "details"
_DETAIL_PREFIX = f"{DETAILS_KEY}."
# WHY: an unlisted artifact field keeps its raw key as its header (never dropped) so a provider-specific field still shows in the sheet.
FIELD_LABELS: Mapping[str, str] = {
    "timestamp_utc": "시각(UTC)",
    "timestamp": "시각",
    "path": "경로",
    "name": "이름",
    "value": "값",
    "url": "URL",
    "title": "제목",
    "size": "크기(byte)",
    "hash_sha256": "SHA-256",
    "type": "유형",
    "source": "출처",
    "source_file_mtime": "파일 수정(사본 기준)",
    # WHY: provenance: most collectors write the time of the file they read, a copy, some the one a record of the evidence holds.
    "modified_at": "수정(사본의 시각일 수 있음)",
    DETAILS_KEY: "그 밖의 세부 항목",
}
_FILE_TIMES = {"source_file_mtime": "파일 수정", "modified_at": "수정"}
_TIME_FACTS = {"_timezone": "시간대", "_origin": "출처"}


def _file_time_labels(detail_rows: Mapping[str, int]) -> dict[str, str]:
    """Headers of the file times of a run that takes them from the evidence: a row with the time of a copy says so in ``<field>_origin``."""
    labels = {}
    for key, label in _FILE_TIMES.items():
        copies = detail_rows.get(f"{key}_origin", 0)
        whose = "" if not copies else "(사본 기준)" if copies >= detail_rows.get(key, 0) else "(일부는 사본 기준)"
        labels[key] = label + whose
        labels.update({f"{key}{suffix}": f"{label} {fact}" for suffix, fact in _TIME_FACTS.items()})
    return labels


def infer_header_pairs(
    sample_row: Mapping[str, object], detail_rows: Mapping[str, int] | None = None, *, recorded_times: bool = False
) -> list[tuple[str, str]]:
    """Header columns (field key, Korean header) from one sample row's keys: no per-type Korean
    column catalog exists server-side yet, so a field missing from FIELD_LABELS keeps its raw key.

    ``detail_rows``: how many rows have each key of ``details``. The :data:`MAX_DETAIL_COLUMNS` most frequent get a
    column (field key ``details.<key>``, for :func:`rows_with_detail_columns`), the others share the ``details`` one.
    ``recorded_times``: the rows hold the file times the evidence records.
    """
    labels = {**FIELD_LABELS, **(_file_time_labels(detail_rows or {}) if recorded_times else {})}
    keys = [key for key in sample_row.keys() if not key.startswith("_")]
    split = [key for key, _ in Counter(detail_rows or {}).most_common(MAX_DETAIL_COLUMNS)]
    # WHY: evidence: a text that the collector stored in part is marked only when its flag is in the row beside it.
    split += dict.fromkeys(flag for key in [*split] if (flag := f"{key.removesuffix('_preview')}{_CUT_FLAG}") in (detail_rows or {}) and flag not in split)
    if len(split) < len(detail_rows or {}) and DETAILS_KEY not in keys:
        keys.append(DETAILS_KEY)
    # WHY: format: a detail can have the name of a field of the row itself ("path", "artifact_type"); its header then says which it is.
    headers = {f"{_DETAIL_PREFIX}{key}": labels.get(key, key) for key in split if key not in sample_row}
    keys += [f"{_DETAIL_PREFIX}{key}" for key in split]
    # WHY: a timestamp column is the report's time basis and reads left-most by forensic report convention.
    keys.sort(key=lambda key: (0 if "timestamp" in key or key.endswith("_utc") else 1, key))
    return [(key, headers.get(key) or labels.get(key, key)) for key in keys]


def rows_with_detail_columns(rows: Iterable[Mapping[str, object]], pairs: Sequence[tuple[str, str]]) -> Iterator[Mapping[str, object]]:
    """Each row with the ``details`` that have a column in ``pairs`` moved to it; the others stay in ``details``."""
    columns = {key.removeprefix(_DETAIL_PREFIX): key for key, _ in pairs if key.startswith(_DETAIL_PREFIX)}
    for row in rows:
        details = row.get(DETAILS_KEY)
        if not isinstance(details, Mapping):
            yield row
            continue
        split = {key: value for key, value in row.items() if key != DETAILS_KEY}
        rest = {}
        for key, value in details.items():
            if key in columns:
                split[columns[key]] = value
            else:
                rest[key] = value
        if rest:
            split[DETAILS_KEY] = rest
        yield split


def distinct_headers(pairs: Sequence[tuple[str, str]]) -> list[str]:
    """The headers of ``pairs``; one that several fields have names its field too."""
    # WHY: format: a detail "name" is labelled "이름", which another detail of the record can be named itself.
    used = Counter(header for _, header in pairs)
    return [f"{header} ({key})" if used[header] > 1 and key != EVIDENCE_PATH_KEY else header for key, header in pairs]


def with_evidence_paths(pairs: Sequence[tuple[str, str]], *, extracted: bool) -> list[tuple[str, str]]:
    """``pairs`` between the path inside the evidence, first, and the place on this computer, last."""
    if not any(key == "path" for key, _ in pairs):
        return list(pairs)
    place = "추출 사본 위치" if extracted else "이 PC의 위치"
    return [(EVIDENCE_PATH_KEY, "증거 경로"), *(pair for pair in pairs if pair[0] != "path"), ("path", place)]


def rows_with_evidence_paths(rows: Iterable[Mapping[str, object]], display: EvidenceDisplay) -> Iterator[Mapping[str, object]]:
    """Each row with :data:`EVIDENCE_PATH_KEY`; the other values that are paths start at the evidence too, ``path`` stays."""
    places = _Places(display)
    for row in rows:
        shown = dict(row)
        for key, value in row.items():
            if key == "path":
                continue
            if isinstance(value, str):
                shown[key] = places.shown(key, value)
            elif isinstance(value, (dict, list)):
                shown[key] = places.nested_text(key, value)
        shown[EVIDENCE_PATH_KEY] = display.show(str(row["path"])) if row.get("path") else ""
        yield shown


def evidence_side_text(display: EvidenceDisplay) -> Callable[[str], str]:
    """A function that lets a text which is a path on this computer start at the evidence."""
    places = _Places(display)
    return lambda text: places.shown("path", text)


# WHY: provenance: the names under which the readers store the place of a file; "evidence_refs" holds "source_path:<path>".
_PATH_FIELD = re.compile(r"(?:^|[._])(?:path|file|folder|dir|root|source|database|location)s?$")
_PATH_REFERENCE = re.compile(r"[a-z_]*path:")
# WHY: format: no Windows file name holds these characters, and what follows a space can be the switches of a command line.
_MORE_THAN_A_PATH = re.compile(r'["<>|*?\x00-\x1f]|\s|://')


class _Places:
    """The folders of this computer the evidence was read from, and what the workbook writes for them.

    A folder this tool extracted to is replaced wherever it stands, the folder of evidence read in place only at the
    start of a path; every other character stays as recorded."""

    def __init__(self, display: EvidenceDisplay) -> None:
        # WHY: provenance: a whole drive ("C:\\") or "/" is no working folder of this computer; the paths a record quotes there are its evidence.
        roots = [root.rstrip("\\/") for root in display.roots if PureWindowsPath(root).name]
        stage = PureWindowsPath(display.stage)
        # WHY: provenance: a moved run names the extraction folder at its old place too, as the folder its old root is in.
        stages = dict.fromkeys(PureWindowsPath(root).parent for root in roots if stage.name and PureWindowsPath(root).parent.name == stage.name)
        if stage.name:
            stages[stage] = None
        extracted = [root for root in roots if any(PureWindowsPath(root).is_relative_to(folder) for folder in stages)]
        self._evidence = display.evidence
        # WHY: provenance: no recorded text of the evidence names a folder this tool made. A hidden stream is extracted next
        # to the file system, at a place that is not in the evidence.
        self._extracted = [
            *((_folder_pattern(root), True) for root in extracted),
            *((_folder_pattern(str(folder)), False) for folder in stages),
        ]
        self._in_place = [(len(root), _path_key(root)) for root in roots if root not in extracted]
        self._stage_name = stage.name.casefold()
        self._names = {json_text(name)[1:-1].casefold() for name in (stage.name, *(PureWindowsPath(root).name for root in roots)) if name}

    def shown(self, name: str, value: str) -> str:
        """The text ``value`` of the field ``name``, from the evidence on when it is a path on this computer."""
        if self._stage_name and self._stage_name in value.casefold():
            for pattern, in_evidence in self._extracted:
                value = pattern.sub(self._root_text if in_evidence else "추출 사본", value)
        for length, folder in self._in_place:
            if len(value) < length or value[length : length + 1] not in ("", "\\", "/") or _path_key(value[:length]) != folder:
                continue
            rest = value[length:]
            if not _PATH_FIELD.search(name) and _MORE_THAN_A_PATH.search(rest):
                return value
            return f"{self._evidence}{EVIDENCE_SEPARATOR}{rest}" if rest else self._evidence
        if name.endswith("_refs") and (label := _PATH_REFERENCE.match(value)):
            return label[0] + self.shown(label[0][:-1], value[label.end() :])
        return value

    def _root_text(self, folder: re.Match[str]) -> str:
        inside = folder.string[folder.end() : folder.end() + 1] in ("\\", "/")
        return self._evidence + EVIDENCE_SEPARATOR if inside else self._evidence

    def nested_text(self, name: str, value: object) -> str:
        text = json_text(value)
        folded = text.casefold()
        return json_text(self._nested(name, value)) if any(folder in folded for folder in self._names) else text

    def _nested(self, name: str, value: object) -> object:
        if isinstance(value, str):
            return self.shown(name, value)
        if isinstance(value, dict):
            shown: dict[str, object] = {}
            for key, item in value.items():
                label = self.shown("", key)
                # WHY: format: Windows paths that differ in case only name one folder; both entries of the record stay.
                shown[key if label in shown else label] = self._nested(key, item)
            return shown
        return [self._nested(name, item) for item in value] if isinstance(value, list) else value


def _folder_pattern(folder: str) -> re.Pattern[str]:
    """``folder`` in any text, with either slash and in any case, but not as a part of a longer folder name."""
    # WHY: format: the message of a read error writes each backslash of the path twice.
    written = r"[\\/]+".join(map(re.escape, re.split(r"[\\/]", folder)))
    return re.compile(rf"(?<![A-Za-z0-9._-]){written}(?![A-Za-z0-9_]|[.-]\w)", re.IGNORECASE)


def _path_key(path: str) -> str:
    return path.replace("\\", "/").casefold()


def listed_export(manifest_path: Path) -> str:
    """The name of the export that the hash list beside it is about; empty without a readable list."""
    try:
        with manifest_path.open(encoding="utf-8-sig", errors=PLAIN_ERRORS, newline="") as handle:
            return next((row.get("파일명") or "" for row in csv.DictReader(handle)), "")
    except (OSError, csv.Error):
        return ""


def artifact_export_is_whole(output_path: Path, manifest_path: Path) -> bool:
    """Whether the workbook has the size and SHA-256 its manifest lists: both belong to one finished export."""
    try:
        with manifest_path.open(encoding="utf-8-sig", errors=PLAIN_ERRORS, newline="") as handle:
            listed = {row.get("파일명"): row for row in csv.DictReader(handle)}.get(output_path.name)
    except (OSError, csv.Error):
        return False
    return (
        listed is not None
        and listed.get("크기(byte)") == str(output_path.stat().st_size)
        and listed.get("SHA-256") == compute_hashes_fresh(output_path)["sha256"]
    )


def write_artifact_export_manifest(manifest_path: Path, produced_files: Sequence[Path]) -> None:
    """Write the "생성된 전자정보.csv" manifest: name, size, MD5, SHA-1, SHA-256 of each produced file."""
    with manifest_path.open("w", encoding="utf-8-sig", errors=PLAIN_ERRORS, newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["파일명", "크기(byte)", "MD5", "SHA-1", "SHA-256"])
        for path in produced_files:
            stat_result = path.stat()
            # WHY: compute_hashes_fresh always re-reads bytes so a stale metadata-keyed cache entry never masks this manifest's digest (core/submission.py's build_submission_manifest uses the same rule).
            hashes = compute_hashes_fresh(path)
            writer.writerow(
                [path.name, stat_result.st_size, hashes["md5"], hashes["sha1"], hashes["sha256"]]
            )
