"""External SQLite tool selection, commands and exports."""

from __future__ import annotations

import hashlib
import subprocess
from collections.abc import Callable
from pathlib import Path

from ..artifact_store import sha256_file as file_sha256
from .constants import SQLITE_TRUSTED_TOOL_PROFILE_VERSION
from .files import file_row, fresh_directory, missing_file_row, tail_text


def sqlite_trusted_tool_profile(
    *,
    database_path: Path,
    wal_path: Path,
    output_dir: Path | None,
    schema_profile: dict[str, object],
    preferred_tool: str | None,
    timeout_seconds: int,
    tool_resolver: Callable[[str], str | None],
    command_runner: Callable[..., subprocess.CompletedProcess[str]],
) -> dict[str, object]:
    selected = select_sqlite_trusted_tool(preferred_tool=preferred_tool, tool_resolver=tool_resolver)
    export_dir = output_dir / "trusted-tool-output" if output_dir is not None else None
    if export_dir is not None:
        export_dir = fresh_directory(export_dir)
    command: list[str] = []
    completed: subprocess.CompletedProcess[str] | None = None
    status = "blocked"
    error = ""
    if selected["available"] and export_dir is not None:
        command = build_sqlite_trusted_tool_command(str(selected["tool"]), database_path, wal_path, export_dir, schema_profile)
        try:
            completed = command_runner(command, text=True, capture_output=True, timeout=timeout_seconds, check=False)
            status = "complete" if completed.returncode == 0 else "failed"
        except Exception as exc:  # pragma: no cover - external runtime dependent
            status = "failed"
            error = str(exc)
    elif selected["available"]:
        status = "blocked"
        error = "output-dir-required-for-trusted-tool-execution"
    exports = inventory_sqlite_trusted_tool_exports(export_dir) if export_dir is not None else []
    return {
        "profile_version": SQLITE_TRUSTED_TOOL_PROFILE_VERSION,
        "status": status,
        "selected_tool": selected,
        "trusted_tool_families": ["sqlite-dissect", "xsqlite"],
        "source": {
            "database": file_row(database_path),
            "wal": file_row(wal_path) if wal_path.is_file() else missing_file_row(wal_path),
        },
        "execution": {
            "command": command,
            "timeout_seconds": timeout_seconds,
            "returncode": completed.returncode if completed is not None else None,
            "stdout_tail": tail_text(completed.stdout if completed is not None else ""),
            "stderr_tail": tail_text(completed.stderr if completed is not None else error),
            **xsqlite_table_record(str(selected["tool"]), command, schema_profile),
        },
        "exports": exports,
        "summary": {
            "tool_run_attempted": bool(selected["available"] and export_dir is not None),
            "tool_run_completed": status == "complete",
            "export_file_count": len(exports),
            "ready_for_candidate_diff": status == "complete" and bool(exports),
        },
        "limitations": [
            "Trusted-tool output is recorded as comparison evidence; automated semantic diff is limited to export presence and hashes in this MVP.",
            "xsqlite requires a concrete table name, so the first parsed table whose name is not option-like is used when xsqlite is selected; "
            "its export file name is made path-safe and recorded beside the original table name.",
        ],
    }


def xsqlite_table_record(tool: str, command: list[str], schema_profile: dict[str, object]) -> dict[str, object]:
    if tool != "xsqlite" or not command:
        return {}
    table_name, export_file = xsqlite_table_target(schema_profile)
    return {"xsqlite_table": {"name": table_name, "export_file": export_file}}


def select_sqlite_trusted_tool(*, preferred_tool: str | None, tool_resolver: Callable[[str], str | None]) -> dict[str, object]:
    candidates = [preferred_tool] if preferred_tool else []
    candidates.extend(["sqlite_dissect", "sqlite-dissect", "xsqlite"])
    seen: list[str] = []
    for candidate in candidates:
        if not candidate or candidate in seen:
            continue
        seen.append(candidate)
        resolved = tool_resolver(candidate)
        if resolved:
            return {"tool": candidate, "path": resolved, "available": True, "candidates": seen}
    return {"tool": preferred_tool or "", "path": "", "available": False, "candidates": seen}


def build_sqlite_trusted_tool_command(tool: str, database_path: Path, wal_path: Path, export_dir: Path, schema_profile: dict[str, object]) -> list[str]:
    if tool in {"sqlite_dissect", "sqlite-dissect"}:
        command = [tool, str(database_path), "--schema-history", "--carve", "-d", str(export_dir), "-e", "csv"]
        if wal_path.is_file():
            command.extend(["-w", str(wal_path)])
        return command
    if tool == "xsqlite":
        table_name, export_file = xsqlite_table_target(schema_profile)
        command = [tool, "recover"]
        if wal_path.is_file():
            command.extend(["--wal", str(wal_path)])
        command.extend([str(database_path), table_name, str(export_dir / export_file)])
        return command
    return [tool, str(database_path), str(export_dir)]


def xsqlite_table_target(schema_profile: dict[str, object]) -> tuple[str, str]:
    """``(table name, export file name)`` for xsqlite; the table name is the evidence's own, unchanged."""
    table_name = first_sqlite_table_name(schema_profile) or "sqlite_schema"
    return table_name, f"{sqlite_export_file_stem(table_name)}-xsqlite.xlsx"


def first_sqlite_table_name(schema_profile: dict[str, object]) -> str | None:
    """First parsed table whose name can be passed as one argument (no NUL, not option-like)."""
    tables = schema_profile.get("tables")
    if not isinstance(tables, list):
        return None
    for table in tables:
        if not isinstance(table, dict) or not isinstance(table.get("name"), str):
            continue
        name = str(table["name"])
        if name and "\x00" not in name and not name.startswith("-"):
            return name
    return None


# WHY: an evidence table name becomes an export file name; these characters would split the path or be refused on Windows.
_EXPORT_NAME_UNSAFE = frozenset('/\\:*?"<>|')
_EXPORT_STEM_MAX = 80


def sqlite_export_file_stem(table_name: str) -> str:
    """A file name stem for ``table_name`` that stays one component inside the export directory.

    Separators, Windows-reserved and non-printable characters become ``_``; leading and trailing
    dots and spaces go (no ``..``, no hidden file); the stem is capped. A stem that had to change
    carries a short SHA-256 of the original name so two different tables never share a file.
    """
    stem = "".join("_" if char in _EXPORT_NAME_UNSAFE or not char.isprintable() else char for char in table_name)
    stem = stem.strip(" .")[:_EXPORT_STEM_MAX]
    if stem == table_name:
        return stem
    digest = hashlib.sha256(table_name.encode("utf-8", "surrogatepass")).hexdigest()[:12]
    return f"{stem or 'table'}-{digest}"


def inventory_sqlite_trusted_tool_exports(export_dir: Path | None) -> list[dict[str, object]]:
    if export_dir is None or not export_dir.exists():
        return []
    rows = []
    for path in sorted(export_dir.rglob("*"), key=lambda item: str(item).lower()):
        if not path.is_file():
            continue
        stat = path.stat()
        rows.append({"path": str(path), "name": path.name, "size_bytes": stat.st_size, "sha256": file_sha256(path)})
    return rows
