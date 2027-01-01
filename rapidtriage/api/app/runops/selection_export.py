"""Export of the rows an examiner selected: one list and, when asked for, copies of the original files in one ZIP.

The request names rows only by their place in the results. The rows are read from the results again, and a file only
through :func:`resolve_allowed_source_file`, so neither the text nor the path of a row comes from the request.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import sqlite3
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import closing
from pathlib import Path

from fastapi import HTTPException

from ....core.artifact_export import (
    DETAILS_KEY,
    evidence_side_text,
    infer_header_pairs,
    rows_with_evidence_paths,
)
from ....core.artifact_profiles import iter_artifact_output_row_views
from ....core.artifact_profiles.hoist_rules import PROFILE_REF_KEY
from ....core.audit import (
    audit_path_for,
    compute_sha256,
    replace_path,
    write_audit_record,
)
from ....core.case_db.helpers import normalize_path_for_db
from ....core.case_db.run_locator import parse_ordinal
from ....core.collector_errors import (
    REASON_LOCKED,
    REASON_PERMISSION,
    classify_collector_error,
)
from ....core.evidence_text import json_text
from ....core.extract import (
    DEFAULT_EXTRACT_MANIFEST_NAME,
    copy_limit_reached,
    holds_secret,
)
from ....core.extract_zip import (
    EXTRACT_ZIP_MAX_BYTES,
    ExtractZipError,
    check_extract_size,
)
from ....core.extraction_failures.stage_files import (
    WINDOWS_MAX_PATH,
    windows_path_length,
)
from ....core.json_stream import JsonStreamError, iter_array_items
from ....core.link_safe_walk import lstat_is_link
from ....core.local_paths import overlapping_roots, path_within
from ....core.report_document import plain_text as markdown_as_text
from ....core.report_items import record_item
from ....core.report_run_record import mapping
from ....core.report_text import CATEGORY_LABELS, REVIEW_LABELS, label
from ....core.selection_export import (
    FILES_FOLDER,
    LIST_NAME,
    SELECTION_COMMAND,
    SHORTEST_ROOM,
    SelectionTable,
    SourceUnreadableError,
    copy_name,
    read_original,
    write_selection,
)
from ....core.source_file_info import (
    COMPUTED_FIELDS,
    HASH_DIFFERS,
    HASH_NAMES,
    NOT_APPLICABLE,
    NOT_RECORDED,
    SOURCE_FILE_FIELDS,
    UNREADABLE,
    ComputedHashes,
    EvidenceFacts,
    exact_time,
    source_file_info,
)
from ....core.submission import case_identity
from ....core.task_labels import TASK_LABELS
from ....core.triage_rules.catalog import load_catalog
from ....core.zip_members import ARCHIVED_SOURCE_SEPARATOR
from ..analyses import (
    ACTIVE_STATUSES,
    ANALYSIS_ID_PATTERN,
    ANALYSIS_RUNNER,
    ROWS_FILE_NAME,
    AnalysisContext,
    AnalysisFailure,
    RunScope,
    analyses_root,
)
from ..files_ntfs import join_files_page, latest_parsed_ntfs_analysis
from ..helpers import default_case_path, resolve_allowed_source_file
from ..json_rows import JsonLayoutError, LazyRows, large_output_index
from ..jsonl_records import iter_jsonl_records
from .artifact_export import run_export_cover
from .submission import case_of_run, load_case_payload_or_empty

SelectedRow = tuple[str, str, str]
"""``(collection, kind, locator)`` of a row in the results."""
FILE_COLLECTIONS = frozenset({"files", "docs"})
_ALL_MARKS = 2**62
ZIP_FILES_MAX_BYTES = EXTRACT_ZIP_MAX_BYTES - 128 * 1024 * 1024
"""Room for the list beside the copies in a ZIP that may be downloaded."""
_ARTIFACT_OUTPUT = "rapidtriage-artifacts-"
_BATCH = 500
# WHY: provenance: these records do not prove that the process which writes the copies has ended.
_MAY_STILL_RUN = frozenset({"owner-missing", "owner-invalid", "heartbeat-stale"})
_LIST_LABELS = {
    ("files", "candidates"): "파일 목록(분석 후보)",
    ("files", "inventory"): "파일 목록(후보 외)",
    ("docs", "candidates"): "문서 목록",
    ("docs", "results"): "문서 목록(검색어 일치)",
    ("timeline", "events"): "타임라인",
    ("indicators", "indicators"): "지표 목록",
    ("indicators", "ioc_scanner_hits"): "지표 규칙 일치 목록",
}
_LEADING = {"number": "번호", "kind": "종류", "title": "이름·내용", "time": "기록의 시각", "time_label": "기록의 시각이 뜻하는 것"}
_COPY = {"copied_as": "ZIP에 넣은 원본 파일"}
_REVIEW = {"review_status": "판정", "review_tags": "태그", "review_note": "메모"}
_FILE_FIELDS = {
    "extension": "확장자", "categories": "분류", "attributes": "파일 속성", "matched_keywords": "일치한 검색어", "title": "제목", "kind": "문서 종류",
    "text_length": "본문 글자 수", "encrypted": "암호화됨", "attachment_count": "첨부 파일 수",
}
_FIELD_LABELS = {**_FILE_FIELDS, "item_path": "파일 안의 위치", "provider": "읽은 도구", "timezone": "시간대", "summary": "요약", "source": "나온 곳", DETAILS_KEY: "그 밖의 세부 항목"}
_NOT_SHOWN = frozenset({"path", "artifact_type", "supported", "artifact_record", PROFILE_REF_KEY})
# WHY: provenance: these fields are the program's checks of itself, not evidence; the console folds the same ones away
# (GOVERNANCE_PATTERN in frontend/src/features/viewer/fieldSheets/keys.ts).
_SELF_CHECK = re.compile(
    r"(^|_)(commercial|validation|validations|blockers|readiness|grade|court_report|accuracy_gates|forensic_review|native_capabilities|uplift)(_|$)"
    r"|_plan(_hash)?$|_plans?_|_manifest(_hash)?$|_review_profile(_hash)?$|_citation_profile(_hash)?$|_integrity_profile$|_depth_manifest"
    r"|^recommended_validation|^artifact_record_contract$|_ready$|^ready_for_|_assessment$|^required_before_report$|^next_validation_step$"
)
_RECORD = "record."
_LEFT_OUT = {
    "max-file-count": "처리할 때 정한 추출 파일 수 한도를 넘음",
    "max-extract-size": "추출 크기 한도를 넘음",
    "secret": "암호나 복구 키가 들어 있는 파일이라 사본을 넣지 않음",
}


def build_selection_export(ctx: AnalysisContext, rows: Sequence[SelectedRow], format_name: str, *, include_files: bool) -> dict[str, object]:
    """Build the export of ``rows`` and publish it as ``<output>/extract/<name>``; nothing is left of one that does not finish."""
    work, spool = ctx.directory / "work", ctx.directory / "rows.db"
    work.mkdir()
    try:
        with closing(sqlite3.connect(spool)) as db:
            made = _Export(ctx, db, work, rows, format_name, include_files).build()
        return _publish(ctx, work, made)
    except OSError as exc:
        raise AnalysisFailure(f"내보낼 파일을 쓰지 못했습니다. 저장할 드라이브의 남은 공간과 권한을 확인하세요: {exc.strerror or exc}") from exc
    finally:
        shutil.rmtree(work, ignore_errors=True)
        spool.unlink(missing_ok=True)


def copies_refused(scope: RunScope) -> str:
    """Why copies of originals may not be written into the result folder; empty when they may."""
    folders = [str(folder) for folder in (scope.output_dir / "extract", analyses_root(scope.output_dir))]
    named = (scope.source.get("source_path"), scope.summary.get("root"))
    # WHY: evidence: the root of an image run is what this program extracted into the result folder, not the evidence.
    evidence = [path for value in named if value and (path := scope.locate(str(value))) and not _extracted_here(scope, path)]
    if not overlapping_roots(evidence, folders):
        return ""
    return (
        "처리 결과 폴더가 증거 폴더와 겹쳐 있어 원본 파일의 사본을 만들지 않았습니다. 사본을 쓰면 증거 폴더의 내용이 바뀝니다. "
        "목록만 내보내거나, 증거 밖의 폴더를 출력 폴더로 정해 다시 처리한 뒤 내보내세요."
    )


def _extracted_here(scope: RunScope, path: str) -> bool:
    is_folder = str(scope.source.get("type") or "folder") in ("folder", "directory")
    return not is_folder and path == scope.locate(str(scope.source.get("analysis_root") or "")) and path_within(path, str(scope.output_dir))


def remove_interrupted_copies(output_dir: Path) -> list[str]:
    """Remove the copies that selection exports which a stopped program left unfinished keep below ``output_dir``.

    Returns the folders that could not be removed. An export that a running process still writes stays, and no link is followed."""
    kept = []
    for state in ANALYSIS_RUNNER.list_states(output_dir):
        if state.get("kind") != SELECTION_COMMAND or state.get("status") in ACTIVE_STATUSES or state.get("interrupted_reason") in _MAY_STILL_RUN:
            continue
        directory = analyses_root(output_dir) / str(state["analysis_id"])
        work = directory / "work"
        try:
            if any(map(lstat_is_link, (directory.parent, directory, work))):
                continue
            shutil.rmtree(work)
        except FileNotFoundError:
            continue
        except OSError:
            kept.append(str(work))
    return kept


def _finished_folder(ctx: AnalysisContext) -> Path:
    return ctx.scope.output_dir / "extract" / f"selection-{ctx.state['analysis_id']}"


def _publish(ctx: AnalysisContext, work: Path, made: dict[str, object]) -> dict[str, object]:
    folder = _finished_folder(ctx)
    folder.parent.mkdir(exist_ok=True)
    replace_path(work, folder)
    read_files = made.pop("read_files")
    write_audit_record(
        audit_path_for(folder),
        command=SELECTION_COMMAND,
        options={"generated_by": ctx.state.get("requested_by"), **{key: made[key] for key in ("format", "row_count", "file_count")}},
        input_records=read_files,  # type: ignore[arg-type]
        output_files=[(SELECTION_COMMAND, folder / str(made["list_file"])), (f"{SELECTION_COMMAND}-manifest", folder / DEFAULT_EXTRACT_MANIFEST_NAME)],
    )
    return {**made, "download_url": f"/api/runs/{ctx.scope.run_id}/extract/{folder.name}/file"}


class _Export:
    """One export: its rows are kept in ``db`` between the steps, so a large selection is never in memory at once."""

    def __init__(
        self, ctx: AnalysisContext, db: sqlite3.Connection, work: Path, rows: Sequence[SelectedRow], format_name: str, include_files: bool
    ) -> None:
        self.ctx, self.db, self.work, self.selected = ctx, db, work, rows
        self.format_name, self.include_files = format_name, include_files
        self.scope: RunScope = ctx.scope
        self.compute = include_files or any(collection in FILE_COLLECTIONS for collection, _kind, _locator in rows)
        case = case_of_run(self.scope.store, self.scope.run_id, self.scope.job)
        self.evidence = EvidenceFacts.for_run(self.scope.summary, case_identity(case.details, case.evidence))
        self.evidence_side = evidence_side_text(self.evidence.display)
        self.file_list_missing = NOT_RECORDED
        self.originals: dict[tuple[str, str, str], tuple[ComputedHashes, str]] = {}
        self.read_sources: dict[Path, tuple[ComputedHashes, str]] = {}
        self.folders: dict[tuple[str, str], bool] = {}
        self.entries: list[dict[str, object]] = []
        self.skipped: list[dict[str, object]] = []
        self.read_files: list[dict[str, object]] = []
        self.copied_bytes = 0
        # WHY: format: Windows refuses a path of 260 characters or more unless its long paths are switched on.
        # The finished folder has another name than the one the copies are written in, and both have to fit.
        longest = max(windows_path_length(str(folder / FILES_FOLDER)) for folder in (work, _finished_folder(ctx)))
        self.name_room = WINDOWS_MAX_PATH - 2 - longest if os.name == "nt" else 255
        self.unread_rows = 0
        self.fields: Counter[str] = Counter()
        self.catalog = load_catalog()
        self.learned: set[tuple[str, str]] = set()
        self.labels: defaultdict[str, set[str]] = defaultdict(set)
        self.differing: set[str] = set()
        db.executescript(
            "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;"
            "CREATE TABLE source (n INTEGER PRIMARY KEY, record TEXT, varying TEXT, path TEXT, label TEXT);"
            "CREATE TABLE file (key TEXT, path TEXT, record TEXT, PRIMARY KEY (key, path)) WITHOUT ROWID;"
            "CREATE TABLE done (n INTEGER PRIMARY KEY, base TEXT, record TEXT);"
        )

    def build(self) -> dict[str, object]:
        manifest = windows_path_length(str(_finished_folder(self.ctx) / DEFAULT_EXTRACT_MANIFEST_NAME))
        if os.name == "nt" and (manifest >= WINDOWS_MAX_PATH or self.include_files and self.name_room < SHORTEST_ROOM):
            raise AnalysisFailure("처리 결과 폴더의 경로가 너무 길어 내보낸 파일을 열 수 없습니다. 더 짧은 경로의 폴더에서 다시 처리한 뒤 내보내세요.")
        self.ctx.set_total(2 * len(self.selected), message="선택한 행을 읽는 중")
        self._read_rows()
        self._find_files()
        self.marks = self._review_marks()
        if self.include_files:
            (self.work / FILES_FOLDER).mkdir()
        self._describe_rows()
        list_file = f"{LIST_NAME}.{self.format_name}"
        self.ctx.set_message("목록 파일을 쓰는 중")
        write_selection(self.work / list_file, self.format_name, self._table(), self._written)
        name = _finished_folder(self.ctx).name
        made = {
            "name": name,
            "format": self.format_name,
            "list_file": list_file,
            "row_count": len(self.selected),
            "unread_row_count": self.unread_rows,
            "file_count": len(self.entries),
            "left_out": [{"reason": reason, "count": count} for reason, count in Counter(str(item["reason"]) for item in self.skipped).most_common()],
            "hash_mismatch_count": len(self.differing),
        }
        list_path = self.work / list_file
        listed = {"relative_path": list_file, "size": list_path.stat().st_size, "sha256": compute_sha256(list_path)}
        manifest = {
            "command": SELECTION_COMMAND,
            "list_only": not self.include_files,
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "requested_by": self.ctx.state.get("requested_by"),
            **made,
            "entries": [listed, *self.entries],
            "skipped": self.skipped,
        }
        text = json.dumps(manifest, ensure_ascii=False, indent=2)
        (self.work / DEFAULT_EXTRACT_MANIFEST_NAME).write_text(text, encoding="utf-8", errors="backslashreplace")
        try:
            check_extract_size(self.work, max_bytes=EXTRACT_ZIP_MAX_BYTES)
        except ExtractZipError as exc:
            if exc.status != 413:
                raise
            raise AnalysisFailure("내보낸 파일이 내려받을 수 있는 크기(2 GB)를 넘습니다. 행을 나누어 여러 번 내보내세요.") from exc
        return {**made, "read_files": self.read_files}

    def _read_rows(self) -> None:
        groups: defaultdict[tuple[str, str, str], dict[int, int]] = defaultdict(dict)
        for number, (collection, kind, locator) in enumerate(self.selected, start=1):
            member, index = split_locator(locator)
            groups[collection, kind, member][index] = number
        followed: defaultdict[str, dict[int, list[int]]] = defaultdict(lambda: defaultdict(list))
        for (collection, kind, member), wanted in groups.items():
            file_rows: dict[tuple[str, str], dict[str, object]] = {}
            listed = self._list_label(collection, kind, member)
            for index, row, varying in self._rows_of(collection, kind, member, wanted):
                self.ctx.check_cancel()
                number = wanted[index]
                path = _row_path(row)
                if not path and collection == "indicators":
                    path, output_kind, at = _indicator_source(row)
                    if output_kind:
                        followed[output_kind][at].append(number)
                self.db.execute(
                    "INSERT INTO source VALUES (?, ?, ?, ?, ?)",
                    (number, json_text(row), json_text(varying) if varying is not row else None, _db_text(path), f"{listed} {index + 1:,}번째 행"),
                )
                if collection == "files":
                    file_rows[f"row:{number}", ""] = row
                if len(file_rows) >= _BATCH:
                    self._join_files(file_rows)
            self._join_files(file_rows)
        for kind, wanted_by in followed.items():
            for index, row, _varying in self._rows_of("artifacts", kind, "artifacts", wanted_by):
                self.db.executemany("UPDATE source SET path = ? WHERE n = ?", [(_db_text(_row_path(row)), number) for number in wanted_by[index]])

    def _list_label(self, collection: str, kind: str, member: str) -> str:
        if collection == "artifacts":
            return f"아티팩트 목록({TASK_LABELS.get(kind, kind)})"
        if collection == "analysis":
            state = ANALYSIS_RUNNER.load_state(self.scope.output_dir, kind) or {}
            return f"추가 분석 결과({state.get('label') or state.get('kind') or kind})"
        return _LIST_LABELS[collection, member]

    def _rows_of(
        self, collection: str, kind: str, member: str, wanted: Mapping[int, object]
    ) -> Iterator[tuple[int, dict[str, object], Mapping[str, object]]]:
        """``(index, row, row without the texts that are the same for its whole type)``; a row that cannot be read is left out."""
        last = max(wanted)
        try:
            if collection == "analysis":
                path = analyses_root(self.scope.output_dir) / kind / ROWS_FILE_NAME
                rows: Iterable[tuple[int, object, object]] = ((index, row, row) for index, _at, row, _line in iter_jsonl_records(path, start=min(wanted)))
            else:
                name = f"artifacts_{kind}" if collection == "artifacts" else collection
                path = self.scope.store.output_path(self.scope.run_id, name)
                if collection == "artifacts":
                    rows = iter_artifact_output_row_views(path)
                elif (large := large_output_index(path)) is not None and (count := large.count(member)) is not None:
                    rows = ((index, row, row) for index in sorted(wanted) if index < count for row in large.rows(member, index, index + 1))
                else:
                    rows = ((index, row, row) for index, row in enumerate(iter_array_items(path, member)))
            for index, row, varying in rows:
                if index in wanted and isinstance(row, dict):
                    yield index, row, varying  # type: ignore[misc]
                if index >= last:
                    return
        except (KeyError, PermissionError, FileNotFoundError, JsonStreamError, JsonLayoutError, UnicodeDecodeError, OSError):
            # WHY: evidence: the rows after damage in a result file are in the list as rows that could not be read.
            return

    def _join_files(self, rows: dict[tuple[str, str], dict[str, object]]) -> None:
        """Store the file records of ``rows`` (by key and path) with the NTFS times of the newest analysis of the volume."""
        if not rows:
            return
        joined: Sequence[object] = list(rows.values())
        if latest_parsed_ntfs_analysis(self.scope) is not None:
            joined = join_files_page(self.scope, {"candidates": joined}, self._candidates())["candidates"]  # type: ignore[assignment]
        self.db.executemany("INSERT OR IGNORE INTO file VALUES (?, ?, ?)", [(*place, json_text(row)) for place, row in zip(rows, joined, strict=True)])
        rows.clear()

    def _candidates(self) -> Sequence[object]:
        path = self.scope.store.output_path(self.scope.run_id, "files")
        large = large_output_index(path)
        if large is not None and large.count("candidates") is not None:
            return LazyRows(large, "candidates")
        found = self.scope.store.read_output(self.scope.run_id, "files").get("candidates")
        return found if isinstance(found, list) else []

    def _find_files(self) -> None:
        """Look up the file list for the files that the other rows name."""
        wanted = {
            _path_key(path)
            for number, stored in self.db.execute("SELECT n, path FROM source WHERE path != ''")
            if self.selected[number - 1][0] != "files"
            for path in _holders(json.loads(stored))
        }
        if not wanted:
            return
        self.ctx.set_message("원본 파일의 기록을 찾는 중")
        found: dict[tuple[str, str], dict[str, object]] = {}
        try:
            path = self.scope.store.output_path(self.scope.run_id, "files")
        except (KeyError, FileNotFoundError):
            return
        except PermissionError:
            self.file_list_missing = UNREADABLE
            return
        try:
            for member in ("candidates", "inventory"):
                for at, row in enumerate(iter_array_items(path, member)):
                    if at % 5000 == 0:
                        self.ctx.check_cancel()
                    path_of_row = str(row.get("path") or "") if isinstance(row, dict) else ""
                    key = _path_key(path_of_row)
                    if key not in wanted:
                        continue
                    found.setdefault((key, _db_text(path_of_row)), row)
                    if len(found) >= _BATCH:
                        self._join_files(found)
        except (JsonStreamError, UnicodeDecodeError, OSError):
            self.file_list_missing = UNREADABLE
        self._join_files(found)

    def _review_marks(self) -> dict[SelectedRow, tuple[str, str, str]] | None:
        """Verdict, tags and note by row; ``None`` when they cannot be read."""
        from ..routes_case_db.reviews import review_map

        found = review_map(self.scope.store, self.scope.run_id, limit=_ALL_MARKS, report=False)
        if found.get("error"):
            return None
        marks: dict[SelectedRow, tuple[str, str, str]] = {}
        for mark in found["marks"] if found["exists"] else _bookmark_marks(self.scope):  # type: ignore[union-attr]
            verdict = label(REVIEW_LABELS, mark["status"]) if mark["status"] not in ("", "unreviewed") else ""
            verdicts = [verdict, "보고서에 포함" if mark["include_in_report"] else ""]
            said = (", ".join(filter(None, verdicts)), ", ".join(mark["tags"]), str(mark["note"]))
            for locator in filter(None, (mark["locator"], mark.get("results_locator"))):
                marks[str(mark["collection"]), str(mark["kind"]), str(locator)] = said
        return marks

    def _describe_rows(self) -> None:
        self.ctx.set_message("원본 파일을 읽는 중" if self.compute else "원본 파일 정보를 적는 중")
        current: dict[str, object] = {}

        def records() -> Iterator[Mapping[str, object]]:
            for number, (collection, _kind, _locator) in enumerate(self.selected, start=1):
                found = self.db.execute("SELECT record, varying, path, label FROM source WHERE n = ?", (number,)).fetchone()
                row = json.loads(found[0]) if found else {}
                current.update(number=number, row=row, path=json.loads(found[2] or '""') if found else "", label=found[3] if found else "")
                yield _shown_fields(collection, json.loads(found[1]) if found and found[1] else row)

        # WHY: provenance: the same rule as the whole export for a path on this computer inside a recorded value.
        for shown in rows_with_evidence_paths(records(), self.evidence.display):
            self.ctx.check_cancel()
            number = int(current["number"])  # type: ignore[call-overload]
            base = self._base(number, current["row"], str(current["path"]), str(current["label"]))  # type: ignore[arg-type]
            record = {key: _as_spreadsheets_show(value) for key, value in shown.items() if not key.startswith("_") and value not in (None, "", "[]", "{}")}
            self.fields.update([*record])
            self.db.execute("INSERT INTO done VALUES (?, ?, ?)", (number, json_text(base), json_text(record)))
            self.ctx.advance()

    def _base(self, number: int, row: Mapping[str, object], path: str, listed: str) -> dict[str, object]:
        collection, kind, locator = self.selected[number - 1]
        if not row:
            self.unread_rows += 1
            member, index = split_locator(locator)
            unread = dict.fromkeys((*_LEADING, *SOURCE_FILE_FIELDS, *_COPY, *_REVIEW), UNREADABLE)
            return {**unread, "number": number, "row_source": f"{self._list_label(collection, kind, member)} {index + 1:,}번째 행"}
        container, archived, _member = path.partition(ARCHIVED_SOURCE_SEPARATOR)
        is_record = collection not in FILE_COLLECTIONS
        member = bool(archived) and collection == "docs"
        holder_row = self._stored(f"row:{number}", "") if collection == "files" else self._file_row(path) or self._file_row(container)
        if holder_row is None and path and self._is_folder(container, collection, kind, locator):
            holder_row = {"entry_type": "folder"}
        file_row = row if member or (holder_row is None and collection == "docs") else holder_row
        computed, copied = None, NOT_APPLICABLE
        if path and (self.include_files or not is_record) and mapping(holder_row).get("entry_type") != "folder":
            computed, copied = self._original(container, holder_row or {}, collection, kind, locator)
        info = source_file_info(
            self.evidence,
            container if is_record else path,
            file_row,
            row_source=listed,
            holder_row=(holder_row or {}) if member else None,
            recorded_hashes=_hashes_in_record(row) if is_record else None,
            computed=computed,
            is_record=is_record,
            missing=NOT_APPLICABLE if not path and collection == "analysis" else self.file_list_missing if path else NOT_RECORDED,
        )
        if info["hash_check"] == HASH_DIFFERS:
            self.differing.add(container)
        return {**self._leading(number, row, collection, kind, info), **info, "copied_as": copied, **self._review(collection, kind, locator)}

    def _leading(self, number: int, row: Mapping[str, object], collection: str, kind: str, info: Mapping[str, object]) -> dict[str, object]:
        if collection in FILE_COLLECTIONS:
            what = {"files": "파일", "docs": "문서"}[collection]
            return {"number": number, "kind": what, "title": info["original_name"], "time": NOT_APPLICABLE, "time_label": NOT_APPLICABLE}
        step = f"artifacts-{kind}" if collection == "artifacts" else collection
        item = record_item(row, step, collection if collection in ("timeline", "indicators") else "", recorded_times=self.scope.job.file_times_recorded, catalog=self.catalog, shown=self.evidence_side)
        time = exact_time(item.time, item.time_zone)
        artifact_type = str(row.get("artifact_type") or "")
        if (artifact_type, kind) not in self.learned:
            self.learned.add((artifact_type, kind))
            self._learn_labels(artifact_type, kind)
        return {
            "number": number,
            "kind": markdown_as_text(item.kind),
            "title": item.title or self.evidence_side(str(row.get("summary") or "")) or info["original_name"],
            "time": time or NOT_RECORDED,
            "time_label": item.time_label if time else NOT_APPLICABLE,
        }

    def _learn_labels(self, artifact_type: str, kind: str) -> None:
        family_id = self.catalog.family_for(artifact_type, kind)
        family = next((entry for entry in self.catalog.families if entry["id"] == family_id), None)
        for column in (*family["core_columns"], *(family.get("aux_columns") or ())) if family else ():
            self.labels[str(column["key"])].add(str(column["label"]))

    def _review(self, collection: str, kind: str, locator: str) -> dict[str, object]:
        if self.marks is None:
            return dict.fromkeys(_REVIEW, UNREADABLE)
        said = self.marks.get((collection, kind, locator), ("", "", ""))
        return {name: text or NOT_RECORDED for name, text in zip(_REVIEW, said, strict=True)}

    def _file_row(self, path: str) -> dict[str, object] | None:
        """The record of the file at ``path``. A path written in another case counts only when it can mean one file."""
        # WHY: evidence: on ext4 and APFS "a.txt" and "A.txt" can be two files, and one must not get the size and hash of the other.
        key = _path_key(path)
        exact = self._stored(key, _db_text(path))
        if exact is not None:
            return exact
        alike = self.db.execute("SELECT record FROM file WHERE key = ? LIMIT 2", (key,)).fetchall()
        return json.loads(alike[0][0]) if len(alike) == 1 else None

    def _stored(self, key: str, path: str) -> dict[str, object] | None:
        found = self.db.execute("SELECT record FROM file WHERE key = ? AND path = ?", (key, path)).fetchone()
        return json.loads(found[0]) if found else None

    def _resolve(self, path: str, collection: str, kind: str, locator: str, *, folder: bool = False) -> Path:
        row = {"analysis_id": kind, "locator": locator} if collection == "analysis" else {}
        return resolve_allowed_source_file(self.scope.store, self.scope.run_id, path, allow_directory=folder, **row)

    def _is_folder(self, path: str, collection: str, kind: str, locator: str) -> bool:
        key = (path, kind if collection == "analysis" else "")
        if key not in self.folders:
            try:
                self.folders[key] = self._resolve(path, collection, kind, locator, folder=True).is_dir()
            except HTTPException:
                self.folders[key] = False
        return self.folders[key]

    def _original(self, path: str, file_row: Mapping[str, object], collection: str, kind: str, locator: str) -> tuple[ComputedHashes, str]:
        """The digests of the file at ``path`` as it is now, and its copy in the ZIP or why there is none; read once per file."""
        # WHY: provenance: an analysis may have read a file that the rows of the run itself give no access to, and two files
        # whose names could not be read in full can have one path; the recovered content then says which one it is.
        content = str(mapping(file_row.get("recovery")).get("content_path") or "")
        key = (path, kind if collection == "analysis" else "", content)
        if key not in self.originals:
            self.originals[key] = self._read_file(path, file_row, collection, kind, locator)
        return self.originals[key]

    def _read_file(self, path: str, file_row: Mapping[str, object], collection: str, kind: str, locator: str) -> tuple[ComputedHashes, str]:
        recovery = mapping(file_row.get("recovery"))
        if recovery.get("recovered_size") == 0 and recovery.get("original_size"):
            return self._left_out(path, "삭제된 파일이며 복구한 내용이 없음", unread=True)
        try:
            source = self._resolve(path, collection, kind, locator)
        except HTTPException as exc:
            content = recovery.get("content_path")
            try:
                source = self._resolve(str(content), collection, kind, locator) if content else None
            except HTTPException:
                source = None
            if source is None:
                why = {403: "이 처리 작업의 증거 밖에 있는 경로라 읽지 않음", 409: "같은 경로의 파일이 두 곳에 있어 읽지 않음"}
                return self._left_out(path, why.get(exc.status_code, "증거에서 파일을 찾지 못함"), unread=True)
        if source not in self.read_sources:
            self.read_sources[source] = self._read_source(path, source)
        return self.read_sources[source]

    def _read_source(self, path: str, source: Path) -> tuple[ComputedHashes, str]:
        copy = None
        try:
            left_out = self._no_copy(source) if self.include_files else ""
            if self.include_files and not left_out:
                copy = f"{FILES_FOLDER}/{copy_name(len(self.entries) + 1, self.evidence.display.name(path), room=self.name_room)}"
            size, digests = read_original(source, self.work / copy if copy else None, self.ctx.check_cancel)
        except SourceUnreadableError as exc:
            if copy:
                (self.work / copy).unlink(missing_ok=True)
            refused = classify_collector_error(exc.__cause__ or exc) in (REASON_LOCKED, REASON_PERMISSION)  # type: ignore[arg-type]
            return self._left_out(path, "다른 프로그램이 쓰는 중이거나 권한이 없음" if refused else "파일을 끝까지 읽지 못함", unread=True)
        self.read_files.append({"label": "exported-original" if copy else "hashed-original", "path": str(source), "size": size, "sha256": digests["sha256"]})
        computed = ComputedHashes(digests)
        if copy is None:
            return (computed, self._left_out(path, left_out)[1]) if left_out else (computed, NOT_APPLICABLE)
        self.copied_bytes += size
        self.entries.append({"evidence_path": self.evidence.display.show(path), "relative_path": copy, "size": size, "sha256": digests["sha256"]})
        return computed, copy

    def _no_copy(self, source: Path) -> str:
        request = self.scope.job.request
        # WHY: evidence: a read-only run keeps the evidence files as they are; a copy in the result folder changes none of them.
        limit = int(request.max_extract_size_bytes) if request else 0
        reached = copy_limit_reached(
            len(self.entries), self.copied_bytes, _size_of(source), max_files=int(request.max_file_count) if request else 0,
            max_bytes=min(limit or ZIP_FILES_MAX_BYTES, ZIP_FILES_MAX_BYTES),
        )
        return _LEFT_OUT.get(reached, "") or (_LEFT_OUT["secret"] if _holds_secret(source) else "")

    def _left_out(self, path: str, reason: str, *, unread: bool = False) -> tuple[ComputedHashes, str]:
        if self.include_files:
            self.skipped.append({"evidence_path": self.evidence.display.show(path), "reason": reason})
        return ComputedHashes({}, reason), f"{UNREADABLE if unread else '넣지 않음'}: {reason}" if self.include_files else NOT_APPLICABLE

    def _table(self) -> SelectionTable:
        details = Counter({key.removeprefix(f"{DETAILS_KEY}."): count for key, count in self.fields.items() if key.startswith(f"{DETAILS_KEY}.")})
        plain = {key: None for key in self.fields if not key.startswith(f"{DETAILS_KEY}.")}
        info = {key: header for key, header in SOURCE_FILE_FIELDS.items() if self.compute or key not in COMPUTED_FIELDS}
        leading = [*{**_LEADING, **info, **(_COPY if self.include_files else {}), **_REVIEW}.items()]
        used = {header for _key, header in leading}
        pairs = leading
        for key, header in infer_header_pairs(plain, details, recorded_times=self.scope.job.file_times_recorded):
            name = key.removeprefix(f"{DETAILS_KEY}.")
            known = self.labels.get(name, set())
            header = _FIELD_LABELS.get(key) or (next(iter(known)) if len(known) == 1 else header)
            header = f"{header} ({name})" if header in used else header
            used.add(header)
            pairs.append((_RECORD + key, header))
        shown = {key.removeprefix(_RECORD) for key, _header in pairs if key.startswith(_RECORD)}

        def rows() -> Iterator[Mapping[str, object]]:
            for base, record in self.db.execute("SELECT base, record FROM done ORDER BY n"):
                fields = json.loads(record)
                rest = {key: fields.pop(key) for key in [*fields] if key not in shown}
                if rest:
                    fields[DETAILS_KEY] = json_text(rest)
                yield {**json.loads(base), **{_RECORD + key: value for key, value in fields.items()}}

        return SelectionTable(self._cover(), pairs, len(self.selected), rows)

    def _cover(self) -> dict[str, object]:
        cover = run_export_cover(
            self.scope.store, self.scope.run_id, self.scope.job, generated_by=str(self.ctx.state.get("requested_by") or ""),
            total_rows=len(self.selected), scope="선택한 항목",
        )
        cover["시간 기준"] = (
            f"{cover['시간 기준'].partition('. ')[0]}. 원본 파일과 기록의 시각은 한국 표준시와 UTC로 적었고, 시간대가 확정되지 않은 "  # type: ignore[attr-defined]
            "현지 시각은 환산하지 않았습니다. 그 뒤의 세부 항목은 기록된 표기 그대로입니다."
        )
        cover["넣지 않은 값"] = "프로그램이 자기 처리를 스스로 점검한 값은 증거가 아니므로 넣지 않았습니다."
        cover["빈 값의 뜻"] = f"‘{NOT_RECORDED}’은 증거나 처리 결과에 기록이 없음, ‘{NOT_APPLICABLE}’은 이 항목에 없는 정보, ‘{UNREADABLE}’은 읽으려 했으나 읽지 못했음을 뜻합니다."
        cover["읽지 못한 행"] = f"{self.unread_rows}개" if self.unread_rows else "없음"
        if self.compute:
            cover["해시가 처리할 때와 다른 파일"] = f"경고: {len(self.differing)}개" if self.differing else "없음"
        if self.include_files:
            cover["ZIP에 넣은 원본 파일"] = f"{len(self.entries)}개"
            cover["ZIP에 넣지 못한 원본 파일"] = f"{len(self.skipped)}개" if self.skipped else "없음"
        return cover

    def _written(self, rows: int) -> None:
        self.ctx.check_cancel()
        done = self.ctx.progress_done() - len(self.selected)
        if rows > done:
            self.ctx.advance(rows - done)


def split_locator(locator: str) -> tuple[str, int]:
    """``/candidates/3`` -> ``("candidates", 3)``; 422 for any other text."""
    parts = locator.split("/")
    index = parse_ordinal(parts[2]) if len(parts) == 3 and not parts[0] else None
    if index is None:
        raise HTTPException(status_code=422, detail=f"행의 위치 형식이 아닙니다: {locator}")
    return parts[1], index


def check_selected_row(collection: str, kind: str, locator: str) -> None:
    """422 unless the three name a row of a result list."""
    member, _index = split_locator(locator)
    known = member == "rows" and ANALYSIS_ID_PATTERN.fullmatch(kind) if collection == "analysis" else member == "artifacts" if collection == "artifacts" else (collection, member) in _LIST_LABELS
    if not known or bool(kind) != (collection in ("analysis", "artifacts")):
        raise HTTPException(status_code=422, detail=f"내보낼 수 없는 목록의 행입니다: {collection} {locator}")


def _as_spreadsheets_show(value: object) -> object:
    return int(value) if isinstance(value, float) and value.is_integer() else value


def _path_key(path: str) -> str:
    return normalize_path_for_db(path)


def _db_text(path: str) -> str:
    return json_text(path) if path else ""


def _holders(path: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys((path, path.partition(ARCHIVED_SOURCE_SEPARATOR)[0])))


def _size_of(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError as exc:
        raise SourceUnreadableError(str(exc)) from exc


def _holds_secret(path: Path) -> bool:
    try:
        return holds_secret(path)
    except OSError as exc:
        raise SourceUnreadableError(str(exc)) from exc


def _row_path(row: Mapping[str, object]) -> str:
    return str(row.get("path") or mapping(row.get("details")).get("source_path") or "")


def _indicator_source(row: Mapping[str, object]) -> tuple[str, str, int]:
    """``(path, "", 0)`` of the first file an indicator was found in, or the kind and index of the artifact row that names it."""
    sources = row.get("sources")
    for source in sources if isinstance(sources, list) else ():
        if not isinstance(source, Mapping):
            continue
        if path := source.get("source_path") or source.get("path"):
            return str(path), "", 0
        name = str(source.get("output_path") or "").replace("\\", "/").rpartition("/")[2]
        parts = str(source.get("pointer") or "").split("/")
        index = parse_ordinal(parts[2]) if len(parts) > 2 and parts[1] == "artifacts" else None
        if name.startswith(_ARTIFACT_OUTPUT) and index is not None:
            return "", name.removeprefix(_ARTIFACT_OUTPUT).removesuffix(".json"), index
    return "", "", 0


def _hashes_in_record(row: Mapping[str, object]) -> dict[str, str]:
    """The digests of the file a record was read from, as its reader recorded them."""
    details = mapping(row.get("details"))
    named = {name: details.get(f"source_{name}") or mapping(details.get("source_hashes")).get(name) for name in HASH_NAMES}
    return {name: str(value).lower() for name, value in named.items() if isinstance(value, str) and value}


def _shown_fields(collection: str, row: Mapping[str, object]) -> dict[str, object]:
    """The fields of the record itself; what the file information says already is left out."""
    if collection in FILE_COLLECTIONS:
        fields = {key: row.get(key) for key in _FILE_FIELDS}
        return {key: ", ".join(CATEGORY_LABELS.get(str(item), str(item)) for item in value) if isinstance(value, list) else value for key, value in fields.items()}
    path = str(row.get("path") or "")
    top = {key: value for key, value in row.items() if key not in _NOT_SHOWN and key != DETAILS_KEY}
    details = mapping(row.get(DETAILS_KEY))
    inside = {"item_path": path} if ARCHIVED_SOURCE_SEPARATOR in path else {}
    if collection in ("timeline", "indicators"):
        top = {key: _result_files_by_name(value) for key, value in top.items()}
        details = {key: _result_files_by_name(value) for key, value in details.items()}
    return {**inside, **top, **{f"{DETAILS_KEY}.{key}": value for key, value in details.items() if value is not None and not _SELF_CHECK.search(key)}}


def _result_files_by_name(value: object) -> object:
    """``value`` with each result file of the run, which it names by its place on this computer, named by its file name."""
    if isinstance(value, list):
        return [_result_files_by_name(item) for item in value]
    if not isinstance(value, dict):
        return value
    shown = {key: _result_files_by_name(item) for key, item in value.items()}
    for key in ("input_file", "output_path"):
        name = str(shown.get(key) or "").replace("\\", "/").rpartition("/")[2]
        if name.startswith("rapidtriage-"):
            shown[key] = name
    return shown


def _bookmark_marks(scope: RunScope) -> Iterator[dict[str, object]]:
    """The verdicts of a run without a case database, which the console keeps as bookmarks of the output rows."""
    for bookmark in load_case_payload_or_empty(default_case_path(scope.store, scope.run_id)).get("bookmarks") or ():  # type: ignore[union-attr]
        reference, review = mapping(bookmark.get("reference")), mapping(bookmark.get("review"))
        command, name = str(reference.get("command") or ""), Path(str(reference.get("file") or "")).name
        yield {
            "collection": command,
            "kind": name.removeprefix(_ARTIFACT_OUTPUT).removesuffix(".json") if command == "artifacts" else "",
            "locator": str(reference.get("pointer") or ""),
            "status": str(review.get("status") or ""),
            "include_in_report": bool(review.get("include_in_report")),
            "tags": [str(tag) for tag in bookmark.get("tags") or ()],
            "note": str(bookmark.get("note") or ""),
        }
