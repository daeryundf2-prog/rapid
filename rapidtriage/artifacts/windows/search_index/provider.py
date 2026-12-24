"""Windows Search index provider and collection summary."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from functools import partial
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._coverage import isolated_rows
from ..._export_rows import ExportRows
from ..._shared import SNAPSHOT_MEMORY_LIMIT, hashed_source_or_refusal
from ..._walk import iter_evidence_paths
from ..system import build_activity_style_row_records
from .constants import (
    EXPORT_HINTS,
    PARSER_VERSION,
    PROVIDER_NAME,
    SEARCH_DB_PATH,
    SEARCH_EDB_PATH,
    SUPPORTED_EXPORT_SUFFIXES,
    WINDOWS_SEARCH_EDB_BLOCKERS,
)
from .edb_candidates import build_edb_candidate_records
from .exports import build_search_index_entry
from .inventory import build_edb_inventory_record, build_windows_db_inventory_record


class WindowsSearchIndexProvider:
    name = PROVIDER_NAME
    collector_kind = "windows-search-index"
    description = "Windows Search index EDB inventory and CSV/JSON export imports"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        records: list[ArtifactRecord] = []
        seen: set[Path] = set()

        def read(path: Path, rows: Callable[[], Iterable[ArtifactRecord]]) -> None:
            records.extend(isolated_rows(self.name, path, rows, subject_ko="Windows 검색 색인 원본을"))

        edb_path = root.joinpath(*SEARCH_EDB_PATH)
        if edb_path.is_file():
            read(edb_path, partial(_edb_records, edb_path))
            seen.add(edb_path.resolve())

        db_path = root.joinpath(*SEARCH_DB_PATH)
        if db_path.is_file():
            read(db_path, partial(_windows_db_records, db_path, root))
            seen.add(db_path.resolve())

        for path in sorted(iter_search_index_candidates(root), key=lambda item: str(item).lower()):
            if not path.is_file():
                continue
            resolved = path.resolve()
            if resolved in seen:
                continue
            lowered = str(path.relative_to(root)).lower()
            if path.name.lower() == "windows.edb":
                read(path, partial(_edb_records, path))
                seen.add(resolved)
            elif path.name.lower() == "windows.db":
                read(path, partial(_windows_db_records, path, root))
                seen.add(resolved)
            elif path.suffix.lower() in SUPPORTED_EXPORT_SUFFIXES and any(hint in lowered for hint in EXPORT_HINTS):
                read(path, partial(_export_records, path))

        yield from records
        summary = build_search_index_summary(root, records)
        if summary is not None:
            yield summary


def _edb_records(path: Path) -> Iterable[ArtifactRecord]:
    inventory = build_edb_inventory_record(path)
    yield inventory
    yield from build_edb_candidate_records(path, inventory.details)


def _windows_db_records(path: Path, root: Path) -> Iterable[ArtifactRecord]:
    inventory = build_windows_db_inventory_record(path, root=root)
    yield inventory
    yield from build_activity_style_row_records(inventory)


def _export_records(path: Path) -> Iterable[ArtifactRecord]:
    snapshot = hashed_source_or_refusal(PROVIDER_NAME, path, algorithms=("sha256",), memory_limit=SNAPSHOT_MEMORY_LIMIT)
    if isinstance(snapshot, ArtifactRecord):
        yield snapshot
        return
    with snapshot:
        rows = ExportRows(snapshot.open(), path.suffix)
        for index, row in enumerate(rows):
            yield build_search_index_entry(path, row, index, snapshot.hashes, rows.encoding)
        error = rows.error_record(PROVIDER_NAME, path)
        if error is not None:
            yield error


def iter_search_index_candidates(root: Path) -> Iterable[Path]:
    """Evidence paths that can yield a search-index record, by name only.

    Parser-quality r2: the collector used to ``is_file()``/``resolve()``/
    ``relative_to()`` every evidence path (19k stat + realpath calls on
    run-subset8, 449 s under the threaded scheduler for 0 rows). Only
    ``Windows.edb``/``Windows.db`` and export files whose suffix and relative
    path match the export hints can produce rows, so everything else is
    dropped with string checks before any filesystem call. The per-path
    checks in ``collect`` are unchanged, so the yielded rows are identical.
    """
    root_text = str(root)
    prefix_length = len(root_text.rstrip("\\/")) + 1
    for path in iter_evidence_paths(root, "*"):
        name = path.name.lower()
        if name in ("windows.edb", "windows.db"):
            yield path
            continue
        if path.suffix.lower() not in SUPPORTED_EXPORT_SUFFIXES:
            continue
        text = str(path)
        if text.startswith(root_text):
            lowered = text[prefix_length:].lower()
        else:
            try:
                lowered = str(path.relative_to(root)).lower()
            except ValueError:
                lowered = text.lower()
        if any(hint in lowered for hint in EXPORT_HINTS):
            yield path


def build_search_index_summary(root: Path, records: Sequence[ArtifactRecord]) -> ArtifactRecord | None:
    entries = [record for record in records if record.artifact_type == "windows-search-index-entry"]
    edb_files = [record for record in records if record.artifact_type == "windows-search-edb-file"]
    edb_pivots = [record for record in records if record.artifact_type == "windows-search-edb-pivot"]
    edb_page_candidates = [record for record in records if record.artifact_type == "windows-search-edb-page-candidate"]
    edb_table_candidates = [record for record in records if record.artifact_type == "windows-search-edb-table-candidate"]
    edb_row_candidates = [record for record in records if record.artifact_type == "windows-search-edb-row-candidate"]
    evidence_groups = (entries, edb_files, edb_pivots, edb_page_candidates, edb_table_candidates, edb_row_candidates)
    if not any(evidence_groups):
        return None
    extension_counts: Counter[str] = Counter()
    source_files = {
        str(record.details.get("source_path") or record.path) for group in evidence_groups for record in group
    }
    for record in entries:
        extension = str(record.details.get("extension") or "")
        if extension:
            extension_counts[extension] += 1
    table_family_counts: Counter[str] = Counter()
    for record in edb_table_candidates:
        table_family = str(record.details.get("table_family") or "")
        if table_family:
            table_family_counts[table_family] += 1
    edb_inventory = []
    edb_string_hit_count = 0
    for record in edb_files:
        details = record.details
        hit_count = int(details.get("extracted_string_count") or 0)
        edb_string_hit_count += hit_count
        edb_inventory.append(
            {
                "source_path": str(details.get("source_path") or record.path),
                "signature_valid": bool(dict(details.get("ese_header") or {}).get("signature_valid")),
                "extracted_string_count": hit_count,
                "native_candidate_metadata": dict(details.get("native_candidate_metadata") or {}),
                "commercial_grade_ready": bool(details.get("commercial_grade_ready")),
                "risk_flags": list(details.get("risk_flags") or [])[:10],
            }
        )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="windows-search-index-summary",
        path=str(root.resolve()),
        supported=True,
        details={
            "parser": "windows-search-index-summary",
            "parser_version": PARSER_VERSION,
            "coverage_status": "summarized",
            "reportability": "triage",
            "source_path": str(root.resolve()),
            "entry_count": len(entries),
            "inventory_count": len(edb_files),
            "edb_pivot_count": len(edb_pivots),
            "edb_page_candidate_count": len(edb_page_candidates),
            "edb_table_candidate_count": len(edb_table_candidates),
            "edb_row_candidate_count": len(edb_row_candidates),
            "source_files": sorted(source_files),
            "extension_counts": [{"value": value, "count": count} for value, count in extension_counts.most_common(25)],
            "table_family_counts": [
                {"value": value, "count": count} for value, count in table_family_counts.most_common(25)
            ],
            "edb_string_hit_count": edb_string_hit_count,
            "edb_inventory": edb_inventory,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": WINDOWS_SEARCH_EDB_BLOCKERS if edb_files else [],
        },
    )
