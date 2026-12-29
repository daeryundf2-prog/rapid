"""Windows Search index provider and collection summary."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.unread_evidence import note_damaged_start
from ..._coverage import unread_page_rows
from ..._export_columns import export_fields
from ..._export_rows import ExportRows
from ..._export_tables import TABLE_SUFFIXES
from ..._shared import SNAPSHOT_MEMORY_LIMIT, hashed_source_or_refusal, mapping_field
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
from .file_items import FILE_TYPE, MISSING_FILE_TYPE, NOTE_TYPE, PAGE_TYPE
from .index_rows import search_index_notes, search_index_rows
from .inventory import (
    build_edb_inventory_record,
    build_windows_db_inventory_record,
    state_decoded_rows,
)


class WindowsSearchIndexProvider:
    name = PROVIDER_NAME
    collector_kind = "windows-search-index"
    description = "Windows Search index: files, mail copies, EDB inventory and CSV/JSON export imports"
    target_platform = "windows"

    def __init__(self, *, verified_volumes: Mapping[Path, str] | None = None) -> None:
        """Only the caller can attest to a complete volume copy and its original drive letter."""
        self._verified_volumes = dict(verified_volumes or {})
        self.collection_notes: list[str] = []

    def supported(self) -> bool:
        return True

    def _index_rows(self, path: Path, inventory: ArtifactRecord, root: Path) -> list[ArtifactRecord]:
        """Rows of one index: its decoded items, or string candidates when its table cannot be decoded."""
        records, summary = search_index_rows(
            path, mapping_field(inventory.details, "source_hashes"), root, verified_volumes=self._verified_volumes
        )
        inventory.details["index_read"] = summary
        from_edb = inventory.artifact_type != "windows-search-db"
        self.collection_notes.extend(search_index_notes(path, summary))
        if from_edb and not mapping_field(inventory.details, "ese_header").get("signature_valid") or mapping_field(inventory.details, "sqlite_schema_inventory").get("open_status") == "not-sqlite-header":
            note_damaged_start(path)
        unreadable, cut, damaged = (int(str(summary[f"{state}_pages"])) for state in ("unreadable", "cut", "damaged"))
        records.extend(unread_page_rows(self.name, path, unreadable, cut_pages=cut, damaged_pages=damaged))
        if summary["table_decoded"]:
            if from_edb:
                state_decoded_rows(inventory.details)
            return records
        candidates = (
            build_edb_candidate_records(path, inventory.details) if from_edb else build_activity_style_row_records(inventory)
        )
        return [*records, *candidates]

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        records: list[ArtifactRecord] = []
        self.collection_notes = []
        seen: set[Path] = set()
        edb_path = root.joinpath(*SEARCH_EDB_PATH)
        if edb_path.is_file():
            inventory = build_edb_inventory_record(edb_path)
            records.append(inventory)
            records.extend(self._index_rows(edb_path, inventory, root))
            seen.add(edb_path.resolve())

        db_path = root.joinpath(*SEARCH_DB_PATH)
        if db_path.is_file():
            inventory = build_windows_db_inventory_record(db_path, root=root)
            records.append(inventory)
            records.extend(self._index_rows(db_path, inventory, root))
            seen.add(db_path.resolve())

        for path in sorted(iter_search_index_candidates(root), key=lambda item: str(item).lower()):
            if not path.is_file():
                continue
            resolved = path.resolve()
            if resolved in seen:
                continue
            lowered = str(path.relative_to(root)).lower()
            if path.name.lower() == "windows.edb":
                inventory = build_edb_inventory_record(path)
                records.append(inventory)
                records.extend(self._index_rows(path, inventory, root))
                seen.add(resolved)
                continue
            if path.name.lower() == "windows.db":
                inventory = build_windows_db_inventory_record(path, root=root)
                records.append(inventory)
                records.extend(self._index_rows(path, inventory, root))
                seen.add(resolved)
                continue
            if path.suffix.lower() not in SUPPORTED_EXPORT_SUFFIXES or not any(hint in lowered for hint in EXPORT_HINTS):
                continue
            snapshot = hashed_source_or_refusal(
                self.name, path, algorithms=("sha256",), memory_limit=SNAPSHOT_MEMORY_LIMIT
            )
            if isinstance(snapshot, ArtifactRecord):
                records.append(snapshot)
                continue
            with snapshot:
                rows = ExportRows(snapshot.open(), path.suffix)
                for index, row in enumerate(rows):
                    if path.suffix.lower() in TABLE_SUFFIXES and not export_fields(row, "search").keys() & {"filepath", "filename", "path", "url", "itempath", "systemitempathdisplay"}:
                        continue
                    records.append(build_search_index_entry(path, row, index, snapshot.hashes, rows.encoding))
                error = rows.error_record(self.name, path)
                if error is not None:
                    records.append(error)

        yield from records
        summary = build_search_index_summary(root, records)
        if summary is not None:
            yield summary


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
    row_types = Counter(record.artifact_type for record in records)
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
            "index_mail_count": row_types["email-message"],
            "index_file_count": row_types[FILE_TYPE] + row_types[MISSING_FILE_TYPE],
            "index_file_absent_count": row_types[MISSING_FILE_TYPE],
            "index_page_count": row_types[PAGE_TYPE],
            "index_note_count": row_types[NOTE_TYPE],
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
