from __future__ import annotations

import datetime as dt
import errno
import hashlib
import json
import os
import shutil
import stat
from collections.abc import Iterable, Mapping, Sequence
from contextlib import ExitStack
from pathlib import Path

from ..artifacts.windows.antiforensics import file_holds_recovery_secret
from ..artifacts.windows.system_extras import file_holds_store_secret
from .audit import compute_sha256, replace_path
from .docs.archive_members import split_member_path
from .e01_lazy import left_without_content
from .extract_stage import copy_stage, remove_copy
from .files import (
    ALL_FILE_CATEGORIES,
    normalize_extensions,
    normalize_text_filters,
    normalized_name_mismatch,
    normalized_path_mismatch,
)
from .files.recorded_times import file_modified
from .input_root import InputRoot, resolve_input_root
from .json_stream import ARRAY_TYPES
from .stream_digest import update_digests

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


def _file_key(path: Path) -> tuple[int, int] | None:
    try:
        info = path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise ExtractError(f"파일을 확인할 수 없습니다. {path} ({exc})") from exc
    return info.st_dev, info.st_ino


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
    payload: Mapping[str, object] | None = None,
    manifest_name: str | None = None,
    report_paths: Sequence[Path] = (),
) -> dict[str, object]:
    listing = input_json if payload is None else None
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

    protected: set[tuple[int, int]] | None = None
    published: set[tuple[int, int]] = set()

    def check_target(target: Path) -> None:
        nonlocal protected
        if (key := _file_key(target)) is None:
            return
        if key in published:
            raise ExtractError(f"목록의 여러 파일이 같은 위치에 복사됩니다. {target}")
        if protected is None:
            # Filters decide what to copy, never which originals may be replaced.
            protected = set()
            if listing and (identity := _file_key(listing)):
                protected.add(identity)
            originals = (path for _, path in selected_items) if len(selected_items) == len(source_items) else (
                resolve_source_path(str(item["path"]), root, input_json.parent) for item in source_items
            )
            for path in originals:
                member = split_member_path(path)
                if identity := _file_key(member[0] if member else path):
                    protected.add(identity)
        if key in protected:
            raise ExtractError(f"입력 목록이나 원본 파일을 덮어씁니다. 다른 출력 위치를 지정하세요. {target}")

    for report in report_paths:
        check_target(report)
    output_dir.mkdir(parents=True, exist_ok=True)
    resolved_output_dir = output_dir.resolve()
    extracted_entries: list[dict[str, object]] = []
    skipped_entries: list[dict[str, object]] = []
    renamed: dict[str, str] = {}
    copied_bytes = 0
    output_device = resolved_output_dir.stat().st_dev
    stages: dict[int, Path] = {}
    with ExitStack() as stack:
        for item, source_path in selected_items:
            if split_member_path(source_path) is not None:
                skipped_entries.append({"original_path": str(source_path), "reason": "inside-archive"})
                continue
            try:
                source_stat = source_path.stat()
            except (FileNotFoundError, NotADirectoryError):
                source_stat = None
            if source_stat is None or not stat.S_ISREG(source_stat.st_mode):
                skipped_entries.append(
                    {
                        "original_path": str(source_path),
                        "reason": "missing",
                    }
                )
                continue

            destination_relative = build_destination_relative_path(source_path, root)
            if manifest_name and root and destination_relative.parts:
                top, *rest = destination_relative.parts
                if top.casefold() == manifest_name.casefold():
                    # The run writes its manifest here after copying. Keep a whole same-named folder together too.
                    if top not in renamed:
                        number = len(renamed) + 1
                        while (name := f"copy-{number}.json") in renamed.values() or (root.root_path / name).exists():
                            number += 1
                        renamed[top] = name
                    destination_relative = Path(renamed[top], *rest)
            destination_path = output_dir / destination_relative
            if destination_path.is_symlink() or not destination_path.resolve().is_relative_to(resolved_output_dir):
                skipped_entries.append(
                    {
                        "original_path": str(source_path),
                        "reason": "destination-outside-output-dir",
                    }
                )
                continue
            if destination_path.parent != output_dir:
                destination_path.parent.mkdir(parents=True, exist_ok=True)

            limit_reached = copy_limit_reached(
                len(extracted_entries), copied_bytes, source_stat.st_size, max_files=max_file_count, max_bytes=max_extract_size_bytes
            )
            reason = ""
            if dry_run:
                reason = "dry-run"
            elif read_only:
                reason = "read-only"
            elif limit_reached:
                reason = limit_reached
            elif not overwrite and destination_path.exists():
                reason = "destination-exists"
            if reason:
                skipped_entries.append({"original_path": str(source_path), "reason": reason})
                continue
            if overwrite:
                check_target(destination_path)
            try:
                with source_path.open("rb") as stream:
                    stream.read(1)
                if problem := left_without_content(source_path):
                    raise OSError(errno.EIO, problem)
            except OSError as exc:
                # WHY: evidence: one file that does not open does not keep the others from the examiner; it is listed with its reason.
                skipped_entries.append({"original_path": str(source_path), "reason": "unreadable", "detail": exc.strerror or type(exc).__name__})
                continue
            if holds_secret(source_path):
                skipped_entries.append(
                    {
                        "original_path": str(source_path),
                        "reason": "secret-redacted",
                        "sha256": compute_sha256(source_path),
                        "size": source_stat.st_size,
                    }
                )
                continue

            # Publication must stay on the destination volume, including mounts below the output folder.
            parent = destination_path.parent
            device = output_device if parent == output_dir else parent.stat().st_dev
            if device not in stages:
                stages[device] = stack.enter_context(copy_stage(output_dir if device == output_device else parent))
            entry, identity = _copy_entry(
                item, source_path, source_stat, destination_path, destination_relative, source_command, overwrite, stages[device]
            )
            if overwrite:
                published.add(identity)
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


def copy_limit_reached(files: int, copied: int, size: int, *, max_files: int, max_bytes: int) -> str:
    """Which limit of the run the next copy of ``size`` bytes would pass; empty when none. ``0`` is no limit."""
    if max_files and files >= max_files:
        return "max-file-count"
    return "max-extract-size" if max_bytes and copied + size > max_bytes else ""


def holds_secret(path: Path) -> bool:
    """Whether a file is never copied verbatim; an export keeps its hash for the chain of custody.

    BitLocker key files (and small texts holding a checksum-valid recovery password), wallet, credential and
    browser-login stores, private keys and texts holding saved passwords (WinSCP INI/.reg, FileZilla <Pass>)."""
    return file_holds_recovery_secret(path) or file_holds_store_secret(path)


def _publish_copy(staged: Path, destination: Path, overwrite: bool) -> None:
    if overwrite:
        replace_path(staged, destination)
        return
    if os.name != "nt":
        # A POSIX rename replaces a concurrent export. Use a link where supported.
        try:
            os.link(staged, destination)
            return
        except FileExistsError:
            raise
        except OSError:
            if os.path.lexists(destination):
                raise FileExistsError(destination) from None
    os.rename(staged, destination)


def _copy_entry(
    item: Mapping[str, object],
    source_path: Path,
    source_stat: os.stat_result,
    destination_path: Path,
    destination_relative: Path,
    source_command: str,
    overwrite: bool,
    staged: Path,
) -> tuple[dict[str, object], tuple[int, int]]:
    """Copy and hash privately so a failed export cannot replace a file or look complete on retry."""
    try:
        shutil.copy2(source_path, staged)
        info = staged.stat()
        if info.st_size != source_stat.st_size:
            raise ExtractError(
                f"복사한 크기가 원본과 달라 저장하지 않았습니다. {source_path} "
                f"(원본 {source_stat.st_size:,}바이트, 사본 {info.st_size:,}바이트)"
            )
        # Windows needs a writable handle to flush even a copy of a read-only file.
        if not info.st_mode & stat.S_IWUSR:
            staged.chmod(info.st_mode | stat.S_IWUSR)
        checksum = hashlib.sha256()
        with staged.open("r+b") as stream:
            os.fsync(stream.fileno())
            if update_digests(stream, checksum) != info.st_size:
                raise ExtractError(f"사본 끝까지 읽지 못해 저장하지 않았습니다. {source_path}")
        if not info.st_mode & stat.S_IWUSR:
            staged.chmod(info.st_mode)
        _publish_copy(staged, destination_path, overwrite)
    finally:
        remove_copy(staged)
    entry: dict[str, object] = {
        "original_path": str(source_path),
        "extracted_path": str(destination_path),
        "relative_path": destination_relative.as_posix(),
        "sha256": checksum.hexdigest(),
        **file_modified(source_path, source_stat).fields("modified_at"),
        "size": info.st_size,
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
    return entry, (info.st_dev, info.st_ino)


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
    source_path = Path(path_value)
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
