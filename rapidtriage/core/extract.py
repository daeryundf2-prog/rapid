from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import stat
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ..artifacts.windows.antiforensics import file_holds_recovery_secret
from ..artifacts.windows.system_extras import file_holds_store_secret
from .audit import compute_sha256
from .docs.archive_members import split_member_path
from .failures import is_path_too_long
from .files import (
    ALL_FILE_CATEGORIES,
    normalize_extensions,
    normalize_text_filters,
    normalized_name_mismatch,
    normalized_path_mismatch,
)
from .input_root import InputRoot, resolve_input_root
from .json_stream import ARRAY_TYPES

SUPPORTED_EXTRACT_COMMANDS: tuple[str, ...] = ("docs", "files")
SUPPORTED_DOC_KINDS: tuple[str, ...] = (
    "cfg",
    "conf",
    "csv",
    "docx",
    "eml",
    "htm",
    "html",
    "ini",
    "json",
    "jsonl",
    "log",
    "md",
    "odp",
    "ods",
    "odt",
    "pdf",
    "pptx",
    "rtf",
    "tsv",
    "txt",
    "xlsx",
    "xml",
    "yaml",
    "yml",
)
DEFAULT_EXTRACT_MANIFEST_NAME = "rapidtriage-extract-manifest.json"


class ExtractError(ValueError):
    """Raised when extract command inputs are invalid."""


def run_extract(
    input_json: Path,
    output_dir: Path,
    *,
    name_contains: Sequence[str] | None = None,
    path_contains: Sequence[str] | None = None,
    extensions: Sequence[str] | None = None,
    categories: Sequence[str] | None = None,
    kinds: Sequence[str] | None = None,
    limit: int = 0,
    dry_run: bool = False,
    read_only: bool = False,
    max_extract_size_bytes: int = 0,
    max_file_count: int = 0,
    overwrite: bool = False,
    reserved_outputs: Sequence[Path] = (),
    payload: Mapping[str, object] | None = None,
) -> dict[str, object]:
    if payload is None:
        payload = load_extract_payload(input_json)
    else:
        payload = validate_extract_payload(payload)
    source_command = payload["command"]
    root = resolve_payload_root(payload.get("root"), input_json.parent)
    source_items = extract_source_items(payload, source_command)
    normalized_name_filters = normalize_text_filters(name_contains)
    normalized_path_filters = normalize_text_filters(path_contains)
    normalized_extensions = normalize_extensions(extensions)
    normalized_categories = normalize_extract_categories(categories, source_command)
    normalized_kinds = normalize_extract_kinds(kinds, source_command)

    selected_items = select_items_for_extraction(
        source_items,
        source_command=source_command,
        root=root,
        input_base_dir=input_json.parent,
        name_contains=normalized_name_filters,
        path_contains=normalized_path_filters,
        extensions=normalized_extensions,
        categories=normalized_categories,
        kinds=normalized_kinds,
        limit=limit,
    )

    output_dir.mkdir(parents=True, exist_ok=True)
    resolved_output_dir = output_dir.resolve()
    extracted_entries: list[dict[str, object]] = []
    skipped_entries: list[dict[str, object]] = []
    copied_bytes = 0
    targets = _CopyTargets(output_dir, reserved_outputs)
    copied_sources: dict[tuple[int, int], Path] = {}
    for item, source_path in selected_items:
        if split_member_path(source_path) is not None:
            skipped_entries.append({"original_path": str(source_path), "reason": "inside-archive"})
            continue
        try:
            source_stat = source_path.stat()
        except (FileNotFoundError, NotADirectoryError):
            source_stat = None
        except OSError as exc:
            skipped_entries.append({"original_path": str(source_path), "reason": "source-unreadable", "error": str(exc)})
            continue
        if source_stat is None or not stat.S_ISREG(source_stat.st_mode):
            skipped_entries.append(
                {
                    "original_path": str(source_path),
                    "reason": "missing",
                }
            )
            continue

        destination_relative = build_destination_relative_path(source_path, root)
        destination_path = output_dir / destination_relative
        try:
            destination_path = targets.destination(destination_relative)
            if destination_path.is_symlink() or not destination_path.resolve().is_relative_to(resolved_output_dir):
                skipped_entries.append(
                    {
                        "original_path": str(source_path),
                        "reason": "destination-outside-output-dir",
                    }
                )
                continue
            prior_source = None
            if copied_sources and destination_path.is_file():
                existing = destination_path.stat()
                prior_source = copied_sources.get((existing.st_dev, existing.st_ino))
            if prior_source is not None and prior_source != source_path:
                destination_path = targets.unused(destination_path)
            destination_relative = destination_path.relative_to(output_dir)
            destination_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            skipped_entries.append(_long_destination_skip(source_path, destination_path, exc))
            continue

        reason = ""
        if dry_run:
            reason = "dry-run"
        elif read_only:
            reason = "read-only"
        elif max_file_count and len(extracted_entries) >= max_file_count:
            reason = "max-file-count"
        elif max_extract_size_bytes and copied_bytes + source_stat.st_size > max_extract_size_bytes:
            reason = "max-extract-size"
        elif destination_path.exists() and not overwrite:
            reason = "destination-exists"
        if reason:
            skipped_entries.append({"original_path": str(source_path), "reason": reason})
            continue
        if file_holds_recovery_secret(source_path) or file_holds_store_secret(source_path):
            # BitLocker key files (and small texts holding a checksum-valid recovery password),
            # wallet/credential/browser-login stores, private keys and texts holding saved passwords
            # (WinSCP INI/.reg, FileZilla <Pass>; R5 L2 + review) are never copied verbatim:
            # the manifest keeps the hash for chain of custody.
            try:
                digest = compute_sha256(source_path)
            except OSError as exc:
                skipped_entries.append({"original_path": str(source_path), "reason": "source-unreadable", "error": str(exc)})
                continue
            skipped_entries.append(
                {
                    "original_path": str(source_path),
                    "reason": "secret-redacted",
                    "sha256": digest,
                    "size": source_stat.st_size,
                }
            )
            continue

        try:
            error = _copy_source(source_path, destination_path)
        except OSError as exc:
            skipped_entries.append(_long_destination_skip(source_path, destination_path, exc))
            continue
        if error is not None:
            skipped_entries.append({"original_path": str(source_path), "reason": "source-unreadable", "error": str(error)})
            continue
        copied = destination_path.stat()
        copied_sources[copied.st_dev, copied.st_ino] = source_path
        entry = _extracted_entry(item, source_path, source_stat, destination_path, destination_relative, source_command, copied.st_size)
        extracted_entries.append(entry)
        copied_bytes += entry["size"]

    return {
        "command": "extract",
        "source_command": source_command,
        "input_json": str(input_json),
        "root": str(root.root_path) if root else None,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "output_dir": str(output_dir),
        "filters": {
            "name_contains": normalized_name_filters,
            "path_contains": normalized_path_filters,
            "extensions": normalized_extensions,
            "categories": normalized_categories if source_command == "files" else [],
            "kinds": normalized_kinds if source_command == "docs" else [],
            "limit": limit,
        },
        "safety": {
            "dry_run": dry_run,
            "read_only": read_only,
            "max_extract_size_bytes": max_extract_size_bytes,
            "max_file_count": max_file_count,
            "overwrite": overwrite,
        },
        "summary": {
            "input_count": len(source_items),
            "selected_count": len(selected_items),
            "extracted_count": len(extracted_entries),
            "skipped_count": len(skipped_entries),
        },
        "entries": extracted_entries,
        "skipped": skipped_entries,
    }


def _long_destination_skip(source: Path, destination: Path, exc: OSError) -> dict[str, object]:
    """The skipped entry of a copy whose path in the output folder is longer than the system allows; any other output
    failure (full disk, no permission) still fails the extraction."""
    if not is_path_too_long(exc):
        raise exc
    return {
        "original_path": str(source),
        "reason": "destination-path-too-long",
        "destination_path_length": len(str(destination)),
        "error": str(exc),
    }


def _copy_source(source: Path, destination: Path) -> OSError | None:
    """Return only source read errors; an output failure must still fail the extraction."""
    if destination.exists() and source.samefile(destination):
        raise shutil.SameFileError(f"{source} and {destination} are the same file")
    try:
        reader = source.open("rb")
    except OSError as exc:
        return exc
    with reader:
        writer = tempfile.NamedTemporaryFile(dir=destination.parent, delete=False)
        staged = Path(writer.name)
        try:
            with writer:
                while True:
                    try:
                        block = reader.read(1024 * 1024)
                    except OSError as exc:
                        return exc
                    if not block:
                        break
                    writer.write(block)
            try:
                shutil.copystat(source, staged)
            except OSError as exc:
                # Metadata can become unreadable after the last read. Fail
                # the export if the error instead concerns the output.
                if exc.filename == str(source):
                    return exc
                raise
            staged.replace(destination)
        finally:
            staged.unlink(missing_ok=True)
    return None


class _CopyTargets:
    """Keep metadata and copies disjoint, even when one needs the other's name as a directory."""

    def __init__(self, output: Path, metadata: Sequence[Path]) -> None:
        paths = [path.resolve() for path in metadata]
        self.files = {str(path).casefold() for path in paths}
        self.reserved = self.files | {str(parent).casefold() for path in paths for parent in path.parents}
        self.directories = {Path(): output}

    def destination(self, relative: Path) -> Path:
        # Sanitizing a component can turn a file and a folder into the same name.
        # Reuse the renamed folder for every selected child.
        for directory in reversed(relative.parents):
            if directory not in self.directories:
                path = self.directories[directory.parent] / directory.name
                if path.is_file() or str(path.resolve()).casefold() in self.files:
                    path = self.unused(path)
                self.directories[directory] = path
        path = self.directories[relative.parent] / relative.name
        if not path.is_symlink() and (path.is_dir() or str(path.resolve()).casefold() in self.reserved):
            return self.unused(path)
        return path

    def unused(self, path: Path) -> Path:
        number = 1
        while True:
            candidate = path.with_name(f"{path.stem}-{number}{path.suffix}")
            if not os.path.lexists(candidate) and str(candidate.resolve()).casefold() not in self.reserved:
                return candidate
            number += 1


def _extracted_entry(
    item: Mapping[str, object],
    source_path: Path,
    source_stat: os.stat_result,
    destination_path: Path,
    destination_relative: Path,
    source_command: str,
    copied_size: int,
) -> dict[str, object]:
    """Manifest row of one copied file."""
    entry: dict[str, object] = {
        "original_path": str(source_path),
        "extracted_path": str(destination_path),
        "relative_path": destination_relative.as_posix(),
        # WHY: this identifies the exported bytes, not a separate acquisition-time source hash.
        "sha256": compute_sha256(destination_path),
        "modified_at": dt.datetime.fromtimestamp(source_stat.st_mtime, tz=dt.timezone.utc).isoformat(),
        "size": copied_size,
    }
    if isinstance(item.get("recovery"), dict):
        entry["recovery"] = dict(item["recovery"])
    if source_command == "files":
        entry["categories"] = extract_candidate_categories(item)
    if source_command == "docs":
        if item.get("kind"):
            entry["kind"] = str(item["kind"])
        if item.get("matched_keywords"):
            entry["matched_keywords"] = list(item["matched_keywords"])
    return entry


def extract_manifest_disabled(payload: Mapping[str, object]) -> bool:
    """Return True for the in-memory extraction-disabled placeholder payload."""
    return bool(payload.get("disabled"))


def build_disabled_extract_payload(
    input_json: Path,
    output_dir: Path,
    *,
    source_command: str,
) -> dict[str, object]:
    """Build the manifest-shaped placeholder used when run extraction is off.

    ``rapidtriage run`` extraction is opt-in (``--extract``). When disabled,
    the run skips the copy+SHA-256 stage entirely and keeps this payload in
    memory so downstream summary/report consumers see the same manifest keys
    with zero counts. Nothing is written to ``output_dir``.
    """
    return {
        "command": "extract",
        "source_command": source_command,
        "input_json": str(input_json),
        "root": None,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "output_dir": str(output_dir),
        "disabled": True,
        "disabled_reason": "extraction-disabled-by-default; rerun with --extract to copy and hash candidates",
        "filters": {
            "name_contains": [],
            "path_contains": [],
            "extensions": [],
            "categories": [],
            "kinds": [],
            "limit": 0,
        },
        "safety": {
            "dry_run": False,
            "read_only": False,
            "max_extract_size_bytes": 0,
            "max_file_count": 0,
            "overwrite": False,
            "extraction_enabled": False,
        },
        "summary": {
            "input_count": 0,
            "selected_count": 0,
            "extracted_count": 0,
            "skipped_count": 0,
        },
        "entries": [],
        "skipped": [],
    }


def load_extract_payload(input_json: Path) -> dict[str, object]:
    try:
        payload = json.loads(input_json.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ExtractError(f"input JSON not found: {input_json}") from exc
    except json.JSONDecodeError as exc:
        raise ExtractError(f"invalid JSON input: {input_json}") from exc
    return validate_extract_payload(payload)


def validate_extract_payload(payload: object) -> dict[str, object]:
    if not isinstance(payload, dict):
        raise ExtractError("input JSON must contain an object payload")
    command = payload.get("command")
    if command not in SUPPORTED_EXTRACT_COMMANDS:
        supported = ", ".join(SUPPORTED_EXTRACT_COMMANDS)
        raise ExtractError(f"input JSON command must be one of: {supported}")
    return payload


def extract_source_items(payload: dict[str, object], source_command: str) -> list[dict[str, object]]:
    key = "candidates" if source_command == "files" else "results"
    source_items = payload.get(key)
    if not isinstance(source_items, ARRAY_TYPES):
        raise ExtractError(f"input JSON is missing a valid '{key}' array")
    normalized_items: list[dict[str, object]] = []
    for item in source_items:
        if not isinstance(item, dict) or not item.get("path"):
            raise ExtractError(f"every '{key}' entry must include a path")
        normalized_items.append(item)
    return normalized_items


def select_items_for_extraction(
    source_items: Sequence[dict[str, object]],
    *,
    source_command: str,
    root: Path | None,
    input_base_dir: Path,
    name_contains: Sequence[str],
    path_contains: Sequence[str],
    extensions: Sequence[str],
    categories: Sequence[str],
    kinds: Sequence[str],
    limit: int,
) -> list[tuple[dict[str, object], Path]]:
    selected: list[tuple[dict[str, object], Path]] = []
    for item in source_items:
        source_path = resolve_source_path(str(item["path"]), root, input_base_dir)
        if root is not None and not source_path.is_relative_to(root.root_path):
            raise ExtractError(
                f"extract source path is outside declared evidence root: {source_path}"
            )
        if normalized_path_mismatch(str(source_path), path_contains):
            continue
        if normalized_name_mismatch(source_path.name, name_contains):
            continue
        if extensions and source_path.suffix.lower() not in extensions:
            continue
        if source_command == "files" and categories:
            item_categories = extract_candidate_categories(item)
            if not any(category in item_categories for category in categories):
                continue
        if source_command == "docs" and kinds:
            kind = str(item.get("kind", "")).lower()
            if kind not in kinds:
                continue
        selected.append((item, source_path))
        if limit and len(selected) >= limit:
            break
    return selected


def normalize_extract_categories(categories: Sequence[str] | None, source_command: str) -> list[str]:
    if not categories:
        return []
    if source_command != "files":
        raise ExtractError("--category can only be used with files JSON input")

    return _supported_choices(categories, ALL_FILE_CATEGORIES, "category")


def normalize_extract_kinds(kinds: Sequence[str] | None, source_command: str) -> list[str]:
    if not kinds:
        return []
    if source_command != "docs":
        raise ExtractError("--kind can only be used with docs JSON input")

    return _supported_choices(kinds, SUPPORTED_DOC_KINDS, "kind")


def _supported_choices(values: Sequence[str], supported: Sequence[str], label: str) -> list[str]:
    """``values`` lowercased, in order and without repeats."""
    normalized: list[str] = []
    for value in values:
        key = value.lower()
        if key not in supported:
            raise ExtractError(f"unsupported {label} for extract: {value} (supported: {', '.join(sorted(supported))})")
        if key not in normalized:
            normalized.append(key)
    return normalized


def resolve_payload_root(root_value: object, base_dir: Path) -> InputRoot | None:
    if not isinstance(root_value, str) or not root_value.strip():
        return None
    root_path = Path(root_value).expanduser()
    if root_path.is_absolute():
        return resolve_input_root(root_path.resolve())
    return resolve_input_root((base_dir / root_path).resolve())


def resolve_source_path(path_value: str, root: InputRoot | None, base_dir: Path) -> Path:
    source_path = Path(path_value).expanduser()
    if source_path.is_absolute():
        return source_path.resolve()
    if root is not None:
        return (root.root_path / source_path).resolve()
    return (base_dir / source_path).resolve()


def build_destination_relative_path(source_path: Path, root: InputRoot | None) -> Path:
    if root is not None:
        try:
            return source_path.relative_to(root.root_path)
        except ValueError:
            raise ExtractError(f"extract source path is outside declared evidence root: {source_path}")

    safe_parts = sanitize_path_parts(source_path.parts, source_path.anchor)
    return Path("_external", *safe_parts)


def sanitize_path_parts(parts: Iterable[str], anchor: str) -> list[str]:
    safe_parts: list[str] = []
    for part in parts:
        if not part or part == anchor:
            continue
        safe_parts.append(part.replace(":", "_"))
    return safe_parts or ["copied-file"]


def extract_candidate_categories(item: dict[str, object]) -> list[str]:
    categories = item.get("categories")
    if isinstance(categories, list):
        return [str(category).lower() for category in categories]
    category = item.get("category")
    if category:
        return [str(category).lower()]
    return []
