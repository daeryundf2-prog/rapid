"""Export of every artifact of a run into one streamed Excel workbook plus a hash manifest.

Cover sheet (표지) + one worksheet per artifact type present in the run, streamed with
``openpyxl``'s write-only mode so memory stays flat regardless of row count (the
``build_artifact_export_workbook`` docstring below has the measured throughput). A CSV
manifest ("생성된 전자정보.csv") lists the other produced files with their size and MD5/SHA-1/SHA-256,
mirroring the hash-manifest shape ``core.submission.build_submission_manifest`` already uses
for the case report / reviewer bundle exports.
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any

from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.cell.cell import ERROR_CODES, ILLEGAL_CHARACTERS_RE

from .. import __version__
from .atomic_files import atomic_output, atomic_write
from .hash_cache import compute_hashes_fresh

if TYPE_CHECKING:
    from openpyxl.worksheet._write_only import WriteOnlyWorksheet

__all__ = [
    "ARTIFACT_EXPORT_MANIFEST_NAME",
    "ARTIFACT_EXPORT_VERSION",
    "CONTROL_CHARS_COVER_KEY",
    "COVER_SHEET_NAME",
    "MAX_SHEET_DATA_ROWS",
    "ArtifactTypeSource",
    "artifact_type_label",
    "build_artifact_export_workbook",
    "build_cover_fields",
    "infer_header_pairs",
    "unique_sheet_title",
    "write_artifact_export_manifest",
]

ARTIFACT_EXPORT_VERSION = "artifact-export-xlsx-v1"
COVER_SHEET_NAME = "표지"
ARTIFACT_EXPORT_MANIFEST_NAME = "생성된 전자정보.csv"
# WHY: the .xlsx format's hard per-sheet row limit (openpyxl raises past it) minus the title and header rows this export always writes.
MAX_SHEET_ROWS = 1_048_576
MAX_SHEET_DATA_ROWS = MAX_SHEET_ROWS - 2
# WHY: the .xlsx format refuses a sheet title over 31 characters (openpyxl raises InvalidSheetNameException past it).
EXCEL_SHEET_NAME_MAX = 31
_INVALID_SHEET_CHARS = frozenset("[]:*?/\\")
# WHY: XML 1.0, the .xlsx part format, holds no control character, lone surrogate, U+FFFE or U+FFFF; openpyxl refuses
# only the first and writes the others into a workbook that then cannot be opened.
_UNSTORABLE_CHARACTERS_RE = re.compile(f"{ILLEGAL_CHARACTERS_RE.pattern}|[\ud800-\udfff\ufffe\uffff]")
CONTROL_CHARS_COVER_KEY = "제어 문자 제거"
# WHY: the .xlsx format holds at most 32,767 UTF-16 units in a cell; openpyxl cuts longer evidence text without a word.
MAX_CELL_CHARS = 32_767
CUT_CELLS_COVER_KEY = "긴 값 잘림"
# WHY: the XLSX number format keeps 15 significant digits, so a longer record id or FILETIME would show other digits.
_EXACT_INTEGER_LIMIT = 10**15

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


def _cell_length(text: str) -> int:
    return len(text) + sum(1 for char in text if char > "\uffff")


def _safe_cell_value(
    sheet: WriteOnlyWorksheet, value: object, altered: Counter[str], cut: Counter[str]
) -> object:
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int) and abs(value) < _EXACT_INTEGER_LIMIT:
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    if isinstance(value, (dict, list)):
        # WHY: nested evidence fields are written as the JSON they are in the run output, not as Python's repr of it.
        text = json.dumps(value, ensure_ascii=False, default=str)
    else:
        text = value if isinstance(value, str) else str(value)
    # WHY: openpyxl raises IllegalCharacterError on control characters a forensic parser can legitimately recover (e.g. a NUL-padded registry string); each altered cell is counted so the cover discloses the changed evidence text.
    text, removed = _UNSTORABLE_CHARACTERS_RE.subn("", text)
    if removed:
        altered[sheet.title] += 1
    if len(text) > MAX_CELL_CHARS // 2 and _cell_length(text) > MAX_CELL_CHARS:
        cut[sheet.title] += 1
        text = text[:MAX_CELL_CHARS]
        while (over := _cell_length(text) - MAX_CELL_CHARS) > 0:
            text = text[: -((over + 1) // 2)]
    if not text.startswith("=") and text not in ERROR_CODES:
        return text
    # WHY: openpyxl stores evidence text starting with "=" as a live formula (=HYPERLINK, =WEBSERVICE) and "#N/A"-like text as an error; an inline-string cell keeps the exact characters inert.
    cell = WriteOnlyCell(sheet, text)
    cell.data_type = "s"
    return cell


class ArtifactTypeSource:
    """One artifact type's sheet(s) worth of data for :func:`build_artifact_export_workbook`.

    ``rows`` is iterated once (streamed): a JSONL-backed run output's rows are read lazily so a
    multi-hundred-thousand-row type never sits fully in memory. ``row_count`` must be the exact
    total (used for the title's "N건" count and to size sheet continuations).
    """

    __slots__ = ("header_pairs", "row_count", "rows", "type_id")

    def __init__(
        self,
        type_id: str,
        rows: Iterable[Mapping[str, object]],
        row_count: int,
        header_pairs: Sequence[tuple[str, str]],
    ) -> None:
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
) -> dict[str, object]:
    """The 표지 sheet's labeled fields (document number, scope, time basis, tool version...)."""
    document_number = hashlib.sha256(
        f"{case_id or run_id}|{run_id}|{generated_at}".encode()
    ).hexdigest()[:12].upper()
    return {
        "문서번호": document_number,
        "사건/처리 작업": case_id or run_id,
        "내보낸 시각": generated_at,
        "내보낸 사람": generated_by or "미기재",
        "범위": f"전체 아티팩트 ({total_rows}건)",
        "시간 기준": f"{time_zone_label} (시각 값은 런 결과 파일에 기록된 그대로)",
        "도구 버전": f"rapidtriage {__version__}",
        "증거명": evidence_name or "미기재",
        "무결성 상태": evidence_integrity_state or "미확인",
    }


def _cover_rows(
    sheet: WriteOnlyWorksheet, cover: Mapping[str, object], altered: Counter[str], cut: Counter[str]
) -> Iterator[list[object]]:
    yield ["전체 아티팩트 내보내기 표지"]
    for key, value in cover.items():
        yield [key, _safe_cell_value(sheet, value, altered, cut)]


def _control_chars_note(altered: Counter[str]) -> str:
    total = sum(altered.values())
    if not total:
        return "없음"
    per_sheet = ", ".join(f"{title} {count}" for title, count in altered.items())
    return (
        f"{total}개 셀 ({per_sheet}): 엑셀이 저장할 수 없는 제어 문자(NUL 등)를 지운 값입니다. "
        "원래 값은 런 결과 파일에 그대로 있습니다."
    )


def _cut_cells_note(cut: Counter[str]) -> str:
    per_sheet = ", ".join(f"{title} {count}" for title, count in cut.items())
    return (
        f"{sum(cut.values())}개 셀 ({per_sheet}): 엑셀 셀 한도({MAX_CELL_CHARS:,}자)를 넘어 앞부분만 넣은 값입니다. "
        "원래 값은 런 결과 파일에 그대로 있습니다."
    )


def build_artifact_export_workbook(
    output_path: Path,
    *,
    cover: Mapping[str, object],
    type_sources: Sequence[ArtifactTypeSource],
    progress: Callable[[int], None] | None = None,
) -> dict[str, object]:
    """Stream ``output_path`` as one .xlsx: the 표지 cover sheet, then one worksheet per
    artifact type (further split into "<label> (2)", "<label> (3)"... past
    :data:`MAX_SHEET_DATA_ROWS` rows).

    Uses ``openpyxl.Workbook(write_only=True)``: rows are appended and flushed without ever
    holding the full sheet in memory, so a run with hundreds of thousands of rows across many
    types exports in bounded memory (measured at roughly 7,500 rows/s on this workstation for a
    synthetic 200,000-row run — see ``tests/test_rapidtriage_artifact_export.py``'s timing test).

    Control characters the .xlsx format cannot store are removed from text cells; the cover's
    last row (:data:`CONTROL_CHARS_COVER_KEY`) and the returned ``control_char_cells`` counts
    (total and per sheet) say how many cells were changed that way. Text over the .xlsx cell
    limit is cut and counted the same way (:data:`CUT_CELLS_COVER_KEY`, ``truncated_cells``).
    """
    workbook = Workbook(write_only=True)
    used_titles: set[str] = set()
    altered: Counter[str] = Counter()
    cut: Counter[str] = Counter()
    cover_sheet = workbook.create_sheet(unique_sheet_title(COVER_SHEET_NAME, used_titles))
    for row in _cover_rows(cover_sheet, cover, altered, cut):
        cover_sheet.append(row)

    sheet_stats: list[dict[str, object]] = []
    total_rows = 0
    for source in type_sources:
        label = artifact_type_label(source.type_id)
        fields = [key for key, _ in source.header_pairs]
        headers = [header for _, header in source.header_pairs]
        row_iter = iter(source.rows)
        remaining = source.row_count
        part = 1
        while remaining > 0:
            this_part_count = min(remaining, MAX_SHEET_DATA_ROWS)
            title = label if part == 1 else f"{label} ({part})"
            sheet = workbook.create_sheet(unique_sheet_title(title, used_titles))
            sheet.append([_safe_cell_value(sheet, f"{label} ({this_part_count}건)", altered, cut)])
            sheet.append([_safe_cell_value(sheet, header, altered, cut) for header in headers])
            written = 0
            for row in row_iter:
                sheet.append([_safe_cell_value(sheet, row.get(field), altered, cut) for field in fields])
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
                }
            )
            remaining -= written
            if written < this_part_count:
                # WHY: defensive only — the source's artifact row stream ran dry before its declared row_count.
                break
            part += 1

    # WHY: the counts are known only after every evidence row streamed; write-only mode still accepts a late row on the earlier cover sheet.
    if cut:
        cover_sheet.append([CUT_CELLS_COVER_KEY, _cut_cells_note(cut)])
    cover_sheet.append([CONTROL_CHARS_COVER_KEY, _control_chars_note(altered)])
    # WHY: a crash while openpyxl zips the artifact export must not leave a truncated .xlsx where the previous export was.
    with atomic_output(output_path) as temporary:
        workbook.save(temporary)
    if progress is not None:
        progress(total_rows)
    return {
        "sheets": sheet_stats,
        "total_rows": total_rows,
        "control_char_cells": sum(altered.values()),
        "truncated_cells": sum(cut.values()),
    }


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
}


def infer_header_pairs(sample_row: Mapping[str, object]) -> list[tuple[str, str]]:
    """Header columns (field key, Korean header) from one sample row's keys: no per-type Korean
    column catalog exists server-side yet, so a field missing from FIELD_LABELS keeps its raw key.
    """
    keys = [key for key in sample_row.keys() if not key.startswith("_")]
    # WHY: a timestamp column is the report's time basis and reads left-most by forensic report convention.
    keys.sort(key=lambda key: (0 if "timestamp" in key or key.endswith("_utc") else 1, key))
    return [(key, FIELD_LABELS.get(key, key)) for key in keys]


def write_artifact_export_manifest(manifest_path: Path, produced_files: Sequence[Path]) -> None:
    """Write the "생성된 전자정보.csv" manifest: name, size, MD5, SHA-1, SHA-256 of each produced file.

    Replaced atomically: a failure while hashing or writing keeps the previous manifest whole.
    """

    def fill(handle: IO[Any]) -> None:
        # WHY: the byte order mark tells spreadsheet programs the CSV is UTF-8 (Korean headers).
        handle.write("\ufeff")
        writer = csv.writer(handle)
        writer.writerow(["파일명", "크기(byte)", "MD5", "SHA-1", "SHA-256"])
        for path in produced_files:
            stat_result = path.stat()
            # WHY: compute_hashes_fresh always re-reads bytes so a stale metadata-keyed cache entry never masks this manifest's digest (core/submission.py's build_submission_manifest uses the same rule).
            hashes = compute_hashes_fresh(path)
            writer.writerow(
                [path.name, stat_result.st_size, hashes["md5"], hashes["sha1"], hashes["sha256"]]
            )

    atomic_write(manifest_path, fill, newline="")
