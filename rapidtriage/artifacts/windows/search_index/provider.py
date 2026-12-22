"""Windows Search index provider and collection summary."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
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
from .edb_candidates import (
    build_edb_page_candidate_records,
    build_edb_pivot_records,
    build_edb_row_candidate_records,
    build_edb_table_candidate_records,
)
from .exports import build_search_index_entry, iter_csv_rows, iter_json_rows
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
        edb_path = root.joinpath(*SEARCH_EDB_PATH)
        if edb_path.is_file():
            inventory = build_edb_inventory_record(edb_path)
            records.append(inventory)
            records.extend(build_edb_pivot_records(edb_path, inventory.details))
            records.extend(build_edb_page_candidate_records(edb_path, inventory.details))
            records.extend(build_edb_table_candidate_records(edb_path, inventory.details))
            records.extend(build_edb_row_candidate_records(edb_path, inventory.details))
            seen.add(edb_path.resolve())

        db_path = root.joinpath(*SEARCH_DB_PATH)
        if db_path.is_file():
            inventory = build_windows_db_inventory_record(db_path, root=root)
            records.append(inventory)
            records.extend(build_activity_style_row_records(inventory))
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
                records.extend(build_edb_pivot_records(path, inventory.details))
                records.extend(build_edb_page_candidate_records(path, inventory.details))
                records.extend(build_edb_table_candidate_records(path, inventory.details))
                records.extend(build_edb_row_candidate_records(path, inventory.details))
                seen.add(resolved)
                continue
            if path.name.lower() == "windows.db":
                inventory = build_windows_db_inventory_record(path, root=root)
                records.append(inventory)
                records.extend(build_activity_style_row_records(inventory))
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
                if path.suffix.lower() == ".csv":
                    rows = iter_csv_rows(snapshot.open())
                else:
                    rows = iter_json_rows(snapshot.read(), json_lines=path.suffix.lower() in {".jsonl", ".ndjson"})
                for index, row in enumerate(rows):
                    records.append(build_search_index_entry(path, row, index, snapshot.hashes))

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
    if (
        not entries
        and not edb_files
        and not edb_pivots
        and not edb_page_candidates
        and not edb_table_candidates
        and not edb_row_candidates
    ):
        return None
    extension_counts: Counter[str] = Counter()
    source_files: set[str] = set()
    for record in entries:
        details = record.details
        extension = str(details.get("extension") or "")
        if extension:
            extension_counts[extension] += 1
        source_path = str(details.get("source_path") or record.path)
        source_files.add(source_path)
    for record in edb_pivots:
        details = record.details
        source_path = str(details.get("source_path") or record.path)
        source_files.add(source_path)
    for record in edb_row_candidates:
        details = record.details
        source_path = str(details.get("source_path") or record.path)
        source_files.add(source_path)
    for record in edb_page_candidates:
        details = record.details
        source_path = str(details.get("source_path") or record.path)
        source_files.add(source_path)
    table_family_counts: Counter[str] = Counter()
    for record in edb_table_candidates:
        details = record.details
        source_path = str(details.get("source_path") or record.path)
        source_files.add(source_path)
        table_family = str(details.get("table_family") or "")
        if table_family:
            table_family_counts[table_family] += 1
    edb_inventory = []
    edb_string_hit_count = 0
    for record in edb_files:
        details = record.details
        source_path = str(details.get("source_path") or record.path)
        source_files.add(source_path)
        hit_count = int(details.get("extracted_string_count") or 0)
        edb_string_hit_count += hit_count
        edb_inventory.append(
            {
                "source_path": source_path,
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
