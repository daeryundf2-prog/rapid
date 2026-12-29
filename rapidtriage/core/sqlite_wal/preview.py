"""WAL preview assembly, safe copies and the Markdown view."""

from __future__ import annotations

import datetime as dt
import hashlib
import shutil
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path

from ..docs import write_result
from ..evidence_text import PLAIN_ERRORS, json_sha256
from .constants import (
    SQLITE_WAL_FRAME_HEADER_SIZE,
    SQLITE_WAL_HEADER_SIZE,
    SQLITE_WAL_PREVIEW_VERSION,
    SqliteWalPreviewError,
)
from .files import (
    file_row,
    fresh_directory,
    missing_file_row,
    missing_safe_copy,
    path_is_relative_to,
    sqlite_sidecar_paths,
)
from .freelist import sqlite_freelist_profile
from .schema import sqlite_database_header_profile, sqlite_schema_profile
from .trusted_diff import (
    sqlite_deleted_candidate_false_positive_profile,
    sqlite_trusted_semantic_diff_profile,
)
from .trusted_tools import sqlite_trusted_tool_profile
from .wal_frames import (
    annotate_wal_records_with_schema,
    missing_wal_info,
    parse_sqlite_wal_file,
    sqlite_wal_deleted_record_candidate_count,
    sqlite_wal_freeblock_preview_count,
    sqlite_wal_schema_mapped_record_count,
)


def build_sqlite_wal_preview(
    *,
    database_path: Path,
    output_dir: Path | None = None,
    max_frames: int = 20,
    preferred_trusted_tool: str | None = None,
    trusted_tool_timeout_seconds: int = 300,
    tool_resolver: Callable[[str], str | None] = shutil.which,
    command_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, object]:
    database_path = database_path.expanduser().resolve()
    if not database_path.is_file():
        raise SqliteWalPreviewError(f"SQLite database not found: {database_path}")
    if max_frames <= 0:
        raise SqliteWalPreviewError("max_frames must be greater than zero")
    if output_dir is not None:
        output_dir = output_dir.expanduser().resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
    safe_copy = build_sqlite_safe_copy(database_path, output_dir=output_dir) if output_dir is not None else missing_safe_copy(database_path)
    analysis_database_path = Path(safe_copy["analysis_database_path"]) if safe_copy.get("analysis_database_path") else database_path
    wal_path = analysis_database_path.with_name(analysis_database_path.name + "-wal")
    shm_path = analysis_database_path.with_name(analysis_database_path.name + "-shm")
    database_header_profile = sqlite_database_header_profile(analysis_database_path)
    wal_info = (
        parse_sqlite_wal_file(wal_path, max_frames=max_frames, header_profile=database_header_profile)
        if wal_path.is_file()
        else missing_wal_info(wal_path)
    )
    schema_profile = sqlite_schema_profile(analysis_database_path)
    schema_profile = annotate_transactions(analysis_database_path, wal_path, wal_info, schema_profile)
    freelist_profile = sqlite_freelist_profile(analysis_database_path, database_header_profile)
    trusted_tool_profile = sqlite_trusted_tool_profile(
        database_path=analysis_database_path,
        wal_path=wal_path,
        output_dir=output_dir,
        schema_profile=schema_profile,
        preferred_tool=preferred_trusted_tool,
        timeout_seconds=trusted_tool_timeout_seconds,
        tool_resolver=tool_resolver,
        command_runner=command_runner,
    )
    trusted_semantic_diff_profile = sqlite_trusted_semantic_diff_profile(wal_info, trusted_tool_profile)
    candidate_false_positive_profile = sqlite_deleted_candidate_false_positive_profile()
    payload_core: dict[str, object] = {
        "command": "sqlite-wal-preview",
        "profile_version": SQLITE_WAL_PREVIEW_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "database": file_row(database_path),
        "analysis_database": file_row(analysis_database_path),
        "safe_copy": safe_copy,
        "wal": wal_info,
        "shm": file_row(shm_path) if shm_path.is_file() else {"path": str(shm_path), "exists": False},
        "schema_profile": schema_profile,
        "database_header_profile": database_header_profile,
        "freelist_profile": freelist_profile,
        "trusted_tool_profile": trusted_tool_profile,
        "trusted_semantic_diff_profile": trusted_semantic_diff_profile,
        "candidate_false_positive_profile": candidate_false_positive_profile,
        "recovery_scope": {
            "wal_detected": bool(wal_info.get("exists")),
            "frame_preview_count": len(wal_info.get("frames", [])) if isinstance(wal_info.get("frames"), list) else 0,
            "deleted_row_recovery_attempted": False,
            "schema_aware_carving_attempted": False,
            "schema_profile_available": schema_profile.get("status") == "parsed",
            "schema_aware_record_mapping_attempted": schema_profile.get("status") == "parsed",
            "schema_mapped_record_count": sqlite_wal_schema_mapped_record_count(wal_info),
            "deleted_record_candidate_count": sqlite_wal_deleted_record_candidate_count(wal_info),
            "trusted_tool_comparison_status": trusted_tool_profile.get("status"),
            "trusted_tool_comparison_ready": trusted_tool_profile.get("summary", {}).get("ready_for_candidate_diff", False),
            "trusted_semantic_diff_status": trusted_semantic_diff_profile.get("status"),
            "trusted_semantic_match_count": trusted_semantic_diff_profile.get("matched_candidate_count", 0),
            "candidate_false_positive_status": candidate_false_positive_profile.get("status"),
            "freelist_profile_available": freelist_profile.get("status") in {"parsed", "empty"},
            "freeblock_preview_count": sqlite_wal_freeblock_preview_count(wal_info),
        },
        "limitations": [
            "MVP previews WAL frames, page hashes, freeblock chains, freelist trunk metadata, and conservative deleted-record candidates; candidates require trusted-tool validation before reporting as recovered rows.",
            "Report-grade recovery requires schema-aware carving and trusted tool comparison such as sqlite-dissect/xsqlite.",
            "Output-backed runs create a hashed working copy of the database with matching -wal/-shm files before preview.",
        ],
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "schema-aware-wal-row-recovery-required",
            "freelist-freeblock-carving-required",
            "trusted-sqlite-dissect-xsqlite-diff-required",
        ],
    }
    payload = {**payload_core, "manifest_sha256": json_sha256(payload_core)}
    if output_dir is not None:
        json_path = output_dir / "sqlite-wal-preview.json"
        markdown_path = output_dir / "sqlite-wal-preview.md"
        write_result(payload, json_path)
        markdown_path.write_text(render_sqlite_wal_preview_markdown(payload), encoding="utf-8", errors=PLAIN_ERRORS)
        payload["outputs"] = {"json": str(json_path), "markdown": str(markdown_path)}
    return payload


def _checkpointed_schema(database: Path, wal: Path, header: dict) -> str:
    """What the database's schema says of the frames before the first page 1 of ``wal``.

    ``""``: no page 1 of this WAL is in the database, so its schema is the older one. ``"same"``: one is, and it was
    written because the database grew. ``"unknown"``: one is, and it can be the first page 1 of another schema.

    WHY: file format: a new schema has a new cookie on page 1, and page 1 also holds the size of the database and its
    freelist. The page before the first page 1 of the WAL is gone, so only that page's reason to be there tells.
    """
    page_size = header["page_size"]
    salts = b"".join(header[key].to_bytes(4, "big") for key in ("salt1", "salt2"))
    first = b""
    grew = False
    committed_size = 0
    checkpointed = False
    with database.open("rb") as main, wal.open("rb") as source:
        stored = main.read(page_size)
        source.seek(SQLITE_WAL_HEADER_SIZE)
        while len(head := source.read(SQLITE_WAL_FRAME_HEADER_SIZE)) == SQLITE_WAL_FRAME_HEADER_SIZE and head[8:16] == salts:
            if int.from_bytes(head[:4], "big") != 1:
                source.seek(page_size, 1)
            else:
                page = source.read(page_size)
                if not first:
                    first = page
                    grew = not any(page[32:40]) and int.from_bytes(page[28:32], "big") > committed_size
                if page == stored:
                    checkpointed = True
                    break
            if not first:
                committed_size = int.from_bytes(head[4:8], "big") or committed_size
    if not checkpointed:
        return ""
    return "same" if grew and stored[40:44] == first[40:44] else "unknown"


def annotate_transactions(database: Path, wal: Path, info: dict, schema: dict) -> dict:
    """Apply each committed schema to its entire transaction, including frames before page one."""
    frames = info.get("frames", [])
    if not frames:
        return schema
    page_size = info["header"]["page_size"]
    basis = _checkpointed_schema(database, wal, info["header"]) if frames[0]["page_number"] != 1 else ""
    checkpointed = basis == "unknown"
    if basis:
        info["earlier_frames_schema"] = basis
    if not any(frame["page_number"] == 1 for frame in frames) and not checkpointed:
        annotate_wal_records_with_schema(info, schema)
        return schema
    pending = []
    applied = 0
    with tempfile.TemporaryDirectory() as directory:
        snapshot = Path(directory) / "snapshot.db"
        for frame in frames:
            pending.append(frame)
            if not frame["is_commit_frame"] or not frame["committed"]:
                continue
            if any(row["page_number"] == 1 for row in pending):
                try:
                    if not applied:
                        shutil.copyfile(database, snapshot)
                    with snapshot.open("r+b") as target, wal.open("rb") as source:
                        limit = database.stat().st_size // page_size + len(frames)
                        for row in frames[applied : frame["frame_index"]]:
                            number = row["page_number"]
                            if not 0 < number <= limit or row["commit_db_size_pages"] > limit:
                                raise OSError("WAL page outside snapshot bounds")
                            offset = SQLITE_WAL_HEADER_SIZE + (row["frame_index"] - 1) * (SQLITE_WAL_FRAME_HEADER_SIZE + page_size)
                            source.seek(offset + SQLITE_WAL_FRAME_HEADER_SIZE)
                            page = source.read(page_size)
                            if hashlib.sha256(page).hexdigest() != row["page_sha256"]:
                                raise OSError("WAL changed while reading")
                            target.seek((number - 1) * page_size)
                            target.write(page)
                            if row["is_commit_frame"]:
                                target.truncate(row["commit_db_size_pages"] * page_size)
                    applied = frame["frame_index"]
                    schema = sqlite_schema_profile(snapshot)
                    checkpointed = False
                    schema["database_path"] = str(database)
                except OSError as exc:
                    applied = 0
                    schema = {"status": "snapshot-unavailable", "error": str(exc)}
            if checkpointed:
                for row in pending:
                    row["page_profile"]["schema_mapping"] = {"status": "historical-schema-unknown"}
            else:
                annotate_wal_records_with_schema({"frames": pending}, schema)
            pending = []
        if any(row["page_number"] == 1 for row in pending):
            for row in pending:
                row["page_profile"]["schema_mapping"] = {"status": "unconfirmed-transaction"}
        elif not checkpointed:
            annotate_wal_records_with_schema({"frames": pending}, schema)
    return schema


def build_sqlite_safe_copy(database_path: Path, *, output_dir: Path) -> dict[str, object]:
    copy_dir = output_dir / "sqlite-wal-evidence-copy"
    if path_is_relative_to(database_path, copy_dir):
        raise SqliteWalPreviewError("SQLite WAL output copy directory must not contain the source database")
    # WHY: Interrupted copies may leave SQLite sidecars. Keep their bytes apart from the next database.
    if copy_dir.is_dir() and not copy_dir.is_symlink() and not (copy_dir / database_path.name).exists():
        orphans = [copy_dir / source.name for source in sqlite_sidecar_paths(database_path)[1:] if not source.exists()]
        orphans = [path for path in orphans if path.is_file() and not path.is_symlink()]
        if orphans:
            archive = fresh_directory(copy_dir / "orphan-sidecars")
            for path in orphans:
                path.rename(archive / path.name)
    copy_dir = fresh_directory(copy_dir)
    copy_rows = []
    for source_path in sqlite_sidecar_paths(database_path):
        destination_path = copy_dir / source_path.name
        if not source_path.exists():
            copy_rows.append({"source": missing_file_row(source_path), "copy": missing_file_row(destination_path), "copied": False, "source_stable": None})
            continue
        source_before = file_row(source_path)
        shutil.copy2(source_path, destination_path)
        copy_row = file_row(destination_path)
        source_after = file_row(source_path)
        copy_rows.append(
            {
                "source": source_after,
                "source_before_sha256": source_before["sha256"],
                "copy": copy_row,
                "copied": True,
                "source_stable": source_before["sha256"] == source_after["sha256"],
                "copy_matches_source_after": copy_row["sha256"] == source_after["sha256"],
            }
        )
    analysis_database_path = copy_dir / database_path.name
    wal_copy = analysis_database_path.with_name(analysis_database_path.name + "-wal")
    return {
        "profile_version": "sqlite-sidecar-safe-copy-v1",
        "copy_directory": str(copy_dir),
        "analysis_database_path": str(analysis_database_path),
        "copied_count": sum(1 for row in copy_rows if row["copied"]),
        "source_stable": all(row["source_stable"] is not False for row in copy_rows),
        "database_copied": analysis_database_path.is_file(),
        "wal_copied": wal_copy.is_file(),
        "sidecars": copy_rows,
        "purpose": "Parse a working copy so recovery preview does not mutate the source SQLite evidence set.",
    }


def render_sqlite_wal_preview_markdown(payload: dict[str, object]) -> str:
    wal = payload.get("wal") if isinstance(payload.get("wal"), dict) else {}
    return "\n".join(
        [
            "# SQLite WAL Recovery MVP Preview",
            "",
            f"- Database: `{payload['database']['path']}`",
            f"- WAL status: `{wal.get('status', '')}`",
            f"- Estimated frames: `{wal.get('estimated_frame_count', 0)}`",
            f"- Preview frames: `{wal.get('preview_frame_count', 0)}`",
            f"- Manifest SHA256: `{payload['manifest_sha256']}`",
            "",
            "This MVP preserves WAL evidence and previews frame/page hashes; deleted-row reconstruction is a later validation step.",
            "",
        ]
    )
