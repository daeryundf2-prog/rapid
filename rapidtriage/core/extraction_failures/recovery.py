"""Recover long-path files and ADS streams and list zero-byte files after tsk_recover."""

from __future__ import annotations

import bisect
import fnmatch
import json
import os
import re
import subprocess
import sys
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .deleted_listing import SOURCE_FLS, write_deleted_log
from .deleted_versions import deleted_log_rows, separate_deleted_versions
from .fls_listing import FlsEntry, classify_listing_entry, iter_fls_listing
from .incomplete_copies import add_incomplete_copies, incomplete_copy_summary
from .listing_match import (
    ExtractedFile,
    iter_extracted_files,
    match_extracted_to_listing,
)
from .stage_files import (
    ADS_DIR_NAME,
    ADS_MAP_NAME,
    ADS_SOURCE_ID,
    EXTRACTION_FAILURES_NAME,
    EXTRACTION_INODE_MAP_NAME,
    FLS_LISTING_NAME,
    GAP_RECOVERY_PROFILE_VERSION,
    GAP_RECOVERY_SUMMARY_NAME,
    LONG_PATH_DIR_NAME,
    LONG_PATH_MAP_NAME,
    LONG_PATH_SOURCE_ID,
    SIZE_MISMATCH_STATUS,
    TSK_RECOVER_STDERR_LOG_NAME,
    WINDOWS_MAX_DIR_PATH,
    WINDOWS_MAX_PATH,
    ZERO_BYTE_LISTING_NAME,
    ZERO_BYTE_SOURCE_ID,
    _hash_file,
    _json_text,
    _write_json,
    extended_length_path,
    normalize_relative_key,
    windows_path_length,
)
from .tsk_stderr import parse_tsk_recover_stderr

LONG_PATH_FALLBACK_MAX_FILES = 50_000
LONG_PATH_FALLBACK_MAX_BYTES = 20 * 1024 * 1024 * 1024
ADS_STREAM_MAX_BYTES = 1024 * 1024
ADS_MAX_STREAMS = 50_000
ICAT_TIMEOUT_SECONDS = 600
FLS_TIMEOUT_SECONDS = 4 * 3600

GAP_RECOVERY_DISABLE_ENV = "RAPIDTRIAGE_E01_GAP_RECOVERY"
GAP_RECOVERY_WORKERS_ENV = "RAPIDTRIAGE_E01_GAP_WORKERS"

StreamRunner = Callable[[Sequence[str], Path], subprocess.CompletedProcess]
# WHY: a split evidence image is given as all its parts in order.
ImageSource = Path | str | Sequence[Path]


# --------------------------------------------------------------------------
# Runners
# --------------------------------------------------------------------------


def default_stream_runner(command: Sequence[str], dest: Path, *, timeout_seconds: int | None = None) -> subprocess.CompletedProcess:
    """Run ``command`` streaming stdout straight into ``dest`` (no buffering in memory)."""
    tool = Path(str(command[0])).stem.lower() if command else ""
    env = None
    command = list(command)
    if tool == "fls" and sys.platform == "darwin" and "-z" in command:
        zone_arg = command.index("-z")
        if command[zone_arg + 1:zone_arg + 2] == ["UTC"]:
            # TSK 4.14 on macOS prints host-local times with -z UTC. Its
            # default timezone honors the child process's TZ environment.
            del command[zone_arg:zone_arg + 2]
            env = {**os.environ, "TZ": "UTC"}
    if timeout_seconds is None:
        timeout_seconds = FLS_TIMEOUT_SECONDS if tool == "fls" else ICAT_TIMEOUT_SECONDS
    dest_text = extended_length_path(dest)
    os.makedirs(os.path.dirname(dest_text), exist_ok=True)
    with open(dest_text, "wb") as handle:
        try:
            completed = subprocess.run(
                command,
                env=env,
                stdout=handle,
                stderr=subprocess.PIPE,
                timeout=timeout_seconds if timeout_seconds > 0 else None,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(list(command), 124, b"", f"timed out after {timeout_seconds}s")
        except OSError as exc:
            return subprocess.CompletedProcess(list(command), 127, b"", str(exc))
    stderr = completed.stderr.decode("utf-8", errors="replace") if isinstance(completed.stderr, bytes) else str(completed.stderr or "")
    return subprocess.CompletedProcess(list(command), completed.returncode, b"", stderr)


def text_runner_stream_adapter(runner: Callable[[Sequence[str]], subprocess.CompletedProcess]) -> StreamRunner:
    """Adapt an injectable text ``runner`` (tests) to the stream-runner contract."""

    def stream(command: Sequence[str], dest: Path) -> subprocess.CompletedProcess:
        result = runner(command)
        payload = result.stdout or b""
        if isinstance(payload, str):
            payload = payload.encode("utf-8", errors="surrogateescape")
        dest_text = extended_length_path(dest)
        os.makedirs(os.path.dirname(dest_text), exist_ok=True)
        with open(dest_text, "wb") as handle:
            handle.write(payload)
        return subprocess.CompletedProcess(list(command), result.returncode, b"", result.stderr or "")

    return stream


def gap_recovery_enabled() -> bool:
    return os.environ.get(GAP_RECOVERY_DISABLE_ENV, "1").strip().lower() not in {"0", "false", "no", "off"}


def gap_recovery_workers() -> int:
    try:
        return max(1, int(os.environ.get(GAP_RECOVERY_WORKERS_ENV, "4")))
    except ValueError:
        return 4


def exists_in_extraction(extract_dir: Path, relative_hint: str, size: int | None = None) -> bool:
    """Whether ``relative_hint`` exists under the extraction root.

    Lossy ``?`` components are matched as single-character wildcards against the
    parent directory listing; extended-length paths avoid ``MAX_PATH``. A wildcard
    also fits other files, so a lossy path counts only when the file has the listed ``size`` (if given).
    """
    parts = [part for part in relative_hint.split("/") if part]
    if not parts:
        return False
    if "?" not in relative_hint:
        return os.path.lexists(extended_length_path(extract_dir.joinpath(*parts)))
    current = [extended_length_path(extract_dir)]
    for part in parts:
        if "?" not in part:
            current = [path for path in (os.path.join(parent, part) for parent in current) if os.path.lexists(path)]
            continue
        regex = re.compile(fnmatch.translate(part.replace("[", "[[]").casefold()))
        found = []
        for parent in current:
            try:
                names = os.listdir(parent)
            except OSError:
                continue
            found.extend(
                os.path.join(parent, name) for name in names if regex.match(unicodedata.normalize("NFC", name).casefold())
            )
        current = found
    return any(size is None or _size_on_disk(path) == size for path in current)


def _size_on_disk(path: str) -> int | None:
    try:
        return os.lstat(path).st_size
    except OSError:
        return None


def extraction_path_too_long(extract_dir: Path, relative_hint: str) -> bool:
    full = str(extract_dir).rstrip("\\/") + "\\" + relative_hint.replace("/", "\\")
    if windows_path_length(full) >= WINDOWS_MAX_PATH:
        return True
    parent = full.rpartition("\\")[0]
    return windows_path_length(parent) >= WINDOWS_MAX_DIR_PATH


# --------------------------------------------------------------------------
# Long-path fallback (P14) / zero-byte listing (P15) / ADS (P17)
# --------------------------------------------------------------------------


def _needs_disk_check(check_disk: bool, extracted_inodes: set[int] | None, entry: FlsEntry) -> bool:
    """Disk probes cost ~60 ms each on deep trees; skip them when the inode map
    (built from a full walk of the extraction root) already answers, except for
    lossy names that could not be path-matched."""
    if not check_disk:
        return False
    return extracted_inodes is None or entry.name_lossy


def select_long_path_targets(
    entries: Sequence[FlsEntry],
    *,
    extract_dir: Path,
    failures: Sequence[Mapping[str, object]] = (),
    extracted_inodes: set[int] | None = None,
    check_disk: bool = True,
) -> list[FlsEntry]:
    """Content-bearing allocated rows that ``tsk_recover`` could not write.

    A row qualifies when its extraction path reaches ``MAX_PATH`` (or its parent
    reaches the 248-char directory limit) or its path starts with a logged
    ``Error Creating File`` prefix. Rows already present on disk (by inode map
    or extended-path existence check) are dropped.
    """
    prefixes = PrefixSet(
        normalize_relative_key(str(row.get("relative_path")))
        for row in failures
        if row.get("reason") == "create-failed" and row.get("relative_path")
    )
    targets: list[FlsEntry] = []
    seen: set[int] = set()
    for entry in entries:
        if classify_listing_entry(entry) != "content" or entry.inode in seen:
            continue
        if extracted_inodes is not None and entry.inode in extracted_inodes:
            continue
        qualifies = extraction_path_too_long(extract_dir, entry.name_hint)
        if not qualifies and prefixes:
            key = normalize_relative_key(entry.name_hint)
            qualifies = prefixes.match(key) is not None
        if not qualifies:
            continue
        if _needs_disk_check(check_disk, extracted_inodes, entry) and exists_in_extraction(
            extract_dir, entry.name_hint, entry.size
        ):
            continue
        seen.add(entry.inode)
        targets.append(entry)
    return targets


class PrefixSet:
    """Prefix membership in O(log n): the set is reduced to prefix-free form."""

    def __init__(self, prefixes: Iterable[str]) -> None:
        kept: list[str] = []
        for prefix in sorted(set(prefix for prefix in prefixes if prefix)):
            if kept and prefix.startswith(kept[-1]):
                continue
            kept.append(prefix)
        self._prefixes = kept

    def __bool__(self) -> bool:
        return bool(self._prefixes)

    def match(self, key: str) -> str | None:
        index = bisect.bisect_right(self._prefixes, key) - 1
        if index >= 0 and key.startswith(self._prefixes[index]):
            return self._prefixes[index]
        return None


def _offset_arguments(offset_sector: int | None, sector_size: int) -> list[str]:
    from ..e01.workflow_records import sector_offset_arguments

    return sector_offset_arguments(offset_sector, sector_size)


def _image_arguments(image: ImageSource) -> list[str]:
    return [str(image)] if isinstance(image, (str, Path)) else [str(part) for part in image]


def _icat_command(image: ImageSource, offset_sector: int | None, sector_size: int, address: str) -> list[str]:
    return ["icat", *_offset_arguments(offset_sector, sector_size), *_image_arguments(image), address]


def _recover_all(
    recover: Callable[[FlsEntry], dict[str, object]], entries: Sequence[FlsEntry], workers: int
) -> list[dict[str, object]]:
    if workers > 1 and len(entries) > 1:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(recover, entries))
    return [recover(entry) for entry in entries]


def _set_recovery_status(row: dict[str, object], result: subprocess.CompletedProcess, entry: FlsEntry) -> None:
    if result.returncode != 0 or row.get("sha256") is None:
        row["status"] = "icat-failed"
        row["error"] = str(result.stderr or row.get("error") or "")[:500]
    elif entry.size is not None and row["size"] != entry.size:
        row["status"] = SIZE_MISMATCH_STATUS
    else:
        row["status"] = "recovered"


def _count_size_mismatches(rows: Sequence[Mapping[str, object]], warnings: list[str], what: str) -> int:
    count = sum(1 for row in rows if row["status"] == SIZE_MISMATCH_STATUS)
    if count:
        warnings.append(f"{count} {what} were read with another size than the file system lists; their content is incomplete or changed")
    return count


def recover_long_path_files(
    targets: Sequence[FlsEntry],
    *,
    stage: Path,
    image: ImageSource,
    offset_sector: int | None,
    sector_size: int = 512,
    stream_runner: StreamRunner,
    max_files: int = LONG_PATH_FALLBACK_MAX_FILES,
    max_bytes: int = LONG_PATH_FALLBACK_MAX_BYTES,
    workers: int = 1,
) -> dict[str, object]:
    long_dir = stage / LONG_PATH_DIR_NAME
    warnings: list[str] = []
    selected: list[FlsEntry] = []
    planned_bytes = 0
    for entry in targets:
        if len(selected) >= max_files:
            warnings.append(f"long-path fallback capped at {max_files} files; {len(targets) - len(selected)} not recovered")
            break
        if planned_bytes + int(entry.size or 0) > max_bytes:
            warnings.append(
                f"long-path fallback capped at {max_bytes} bytes; {len(targets) - len(selected)} files not recovered"
            )
            break
        planned_bytes += int(entry.size or 0)
        selected.append(entry)

    def recover(entry: FlsEntry) -> dict[str, object]:
        dest = long_dir / f"{entry.inode}.bin"
        result = stream_runner(_icat_command(image, offset_sector, sector_size, str(entry.inode)), dest)
        row: dict[str, object] = {
            "inode": entry.inode,
            "address": entry.address,
            "original_relative_path": _json_text(entry.name_hint),
            "name_lossy": entry.name_lossy,
            "recovered_path": str(dest),
            "listing_size": entry.size,
            "timestamps": entry.timestamps(),
            "returncode": result.returncode,
        }
        try:
            size, sha256 = _hash_file(dest)
            row["size"] = size
            row["sha256"] = sha256
        except OSError as exc:
            row["size"] = None
            row["sha256"] = None
            row["error"] = str(exc)
        _set_recovery_status(row, result, entry)
        return row

    rows = _recover_all(recover, selected, workers)
    recovered = [row for row in rows if row["status"] == "recovered"]
    mismatched = _count_size_mismatches(rows, warnings, "files beyond Windows MAX_PATH")
    payload = {
        "profile_version": GAP_RECOVERY_PROFILE_VERSION,
        "source_id": LONG_PATH_SOURCE_ID,
        "target_count": len(targets),
        "attempted_count": len(rows),
        "recovered_count": len(recovered),
        "recovered_bytes": sum(int(row.get("size") or 0) for row in recovered),
        "size_mismatch_count": mismatched,
        "failed_count": len(rows) - len(recovered) - mismatched,
        "caps": {"max_files": max_files, "max_bytes": max_bytes},
        "warnings": warnings,
        "files": rows,
    }
    _write_json(stage / LONG_PATH_MAP_NAME, payload)
    return payload


def build_zero_byte_listing(
    entries: Sequence[FlsEntry],
    *,
    stage: Path,
    extract_dir: Path,
    extracted_inodes: set[int] | None = None,
    check_disk: bool = True,
) -> dict[str, object]:
    rows: list[dict[str, object]] = []
    skipped_on_disk = 0
    for entry in entries:
        if classify_listing_entry(entry) != "zero-byte":
            continue
        if extracted_inodes is not None and entry.inode in extracted_inodes:
            skipped_on_disk += 1
            continue
        if _needs_disk_check(check_disk, extracted_inodes, entry) and exists_in_extraction(
            extract_dir, entry.name_hint, entry.size
        ):
            skipped_on_disk += 1
            continue
        rows.append(
            {
                "inode": entry.inode,
                "address": entry.address,
                "relative_path": _json_text(entry.name_hint),
                "name_lossy": entry.name_lossy,
                "size": 0,
                "timestamps": entry.timestamps(),
            }
        )
    payload = {
        "profile_version": GAP_RECOVERY_PROFILE_VERSION,
        "source_id": ZERO_BYTE_SOURCE_ID,
        "count": len(rows),
        "skipped_present_on_disk": skipped_on_disk,
        "limitation": (
            "Rows come from the fls -rpl listing ($DATA size column == 0). Names are decoded from the "
            "ANSI code page TSK win32 prints; '?' marks characters lost in that conversion. Inode is authoritative."
        ),
        "files": rows,
    }
    _write_json(stage / ZERO_BYTE_LISTING_NAME, payload)
    return payload


def recover_ads_streams(
    entries: Sequence[FlsEntry],
    *,
    stage: Path,
    image: ImageSource,
    offset_sector: int | None,
    sector_size: int = 512,
    stream_runner: StreamRunner,
    max_stream_bytes: int = ADS_STREAM_MAX_BYTES,
    max_streams: int = ADS_MAX_STREAMS,
    workers: int = 1,
) -> dict[str, object]:
    ads_dir = stage / ADS_DIR_NAME
    streams = [entry for entry in entries if classify_listing_entry(entry) == "ads"]
    streams.sort(key=lambda entry: (entry.stream_name.casefold() != "zone.identifier", entry.inode, entry.attr_id or 0))
    warnings: list[str] = []
    if len(streams) > max_streams:
        warnings.append(f"ADS recovery capped at {max_streams} streams; {len(streams) - max_streams} not recovered")
    selected = streams[:max_streams]

    def recover(entry: FlsEntry) -> dict[str, object]:
        row: dict[str, object] = {
            "inode": entry.inode,
            "attr_type": entry.attr_type,
            "attr_id": entry.attr_id,
            "address": entry.address,
            "host_relative_path": _json_text(entry.host_hint),
            "stream_name": _json_text(entry.stream_name),
            "name_lossy": entry.name_lossy,
            "listing_size": entry.size,
            "timestamps": entry.timestamps(),
            "recovered_path": None,
        }
        if entry.size is not None and entry.size > max_stream_bytes:
            row["status"] = "skipped-size-cap"
            return row
        if entry.attr_type is None or entry.attr_id is None:
            row["status"] = "skipped-no-attribute-id"
            return row
        dest = ads_dir / f"{entry.inode}-{entry.attr_type}-{entry.attr_id}.bin"
        result = stream_runner(_icat_command(image, offset_sector, sector_size, entry.address), dest)
        row["recovered_path"] = str(dest)
        try:
            size, sha256 = _hash_file(dest)
            row["size"] = size
            row["sha256"] = sha256
        except OSError as exc:
            row["error"] = str(exc)
        _set_recovery_status(row, result, entry)
        return row

    rows = _recover_all(recover, selected, workers)
    mismatched = _count_size_mismatches(rows, warnings, "alternate data streams")
    oversized = sum(1 for row in rows if row["status"] == "skipped-size-cap")
    if oversized:
        warnings.append(f"{oversized} alternate data streams larger than {max_stream_bytes:,} bytes were not recovered ({ADS_MAP_NAME})")
    payload = {
        "profile_version": GAP_RECOVERY_PROFILE_VERSION,
        "source_id": ADS_SOURCE_ID,
        "stream_count": len(streams),
        "recovered_count": sum(1 for row in rows if row["status"] == "recovered"),
        "size_mismatch_count": mismatched,
        "failed_count": sum(1 for row in rows if row["status"] in {"icat-failed", "skipped-no-attribute-id"}),
        "zone_identifier_count": sum(1 for entry in streams if entry.stream_name.casefold() == "zone.identifier"),
        "skipped_size_cap_count": oversized,
        "caps": {"max_stream_bytes": max_stream_bytes, "max_streams": max_streams},
        "warnings": warnings,
        "streams": rows,
    }
    _write_json(stage / ADS_MAP_NAME, payload)
    return payload


def write_extraction_inode_map(
    stage: Path,
    matches: Mapping[str, tuple[FlsEntry, str]],
    unmatched: Sequence[ExtractedFile],
) -> dict[str, int]:
    counts: dict[str, int] = {}
    path = stage / EXTRACTION_INODE_MAP_NAME
    with open(extended_length_path(path), "w", encoding="utf-8", errors="backslashreplace") as handle:
        for rel, (entry, method) in matches.items():
            counts[method] = counts.get(method, 0) + 1
            handle.write(
                json.dumps(
                    {"relative_path": rel, "inode": entry.inode, "size": entry.size, "match": method},
                    ensure_ascii=False,
                )
                + "\n"
            )
        for item in unmatched:
            counts["unmatched"] = counts.get("unmatched", 0) + 1
            handle.write(
                json.dumps(
                    {"relative_path": item.relative_path, "inode": None, "size": item.size, "match": "unmatched"},
                    ensure_ascii=False,
                )
                + "\n"
            )
    return counts


def record_tsk_recover_stderr(stage: Path, extract_dir: Path, stderr: str) -> list[dict[str, object]]:
    """Persist the full ``tsk_recover`` stderr and its parsed failure rows."""
    stage.mkdir(parents=True, exist_ok=True)
    with open(extended_length_path(stage / TSK_RECOVER_STDERR_LOG_NAME), "w", encoding="utf-8", errors="surrogateescape") as handle:
        handle.write(stderr)
    failures = parse_tsk_recover_stderr(stderr, extract_root=extract_dir)
    _write_failures(stage, failures)
    return failures


def _resolve_failure_inodes(failures: Sequence[dict[str, object]], entries: Sequence[FlsEntry]) -> None:
    """Add the listing's inode (or the candidates) to every creation failure that names none."""
    # Resolve inodes for creation failures by logged-prefix match against the listing.
    content_rows = sorted(
        ((normalize_relative_key(entry.name_hint), entry) for entry in entries if classify_listing_entry(entry) == "content"),
        key=lambda item: item[0],
    )
    content_keys = [key for key, _entry in content_rows]
    for row in failures:
        if row.get("reason") != "create-failed" or not row.get("relative_path") or row.get("inode") is not None:
            continue
        prefix = normalize_relative_key(str(row["relative_path"]))
        hits = []
        index = bisect.bisect_left(content_keys, prefix)
        while index < len(content_rows) and content_keys[index].startswith(prefix):
            hits.append(content_rows[index][1])
            index += 1
        if len(hits) == 1:
            row["inode"] = hits[0].inode
            row["listing_size"] = hits[0].size
        elif hits:
            row["candidate_inodes"] = [entry.inode for entry in hits[:16]]


def _metadata_failures(entries: Sequence[FlsEntry]) -> list[dict[str, object]]:
    """Allocated file names whose metadata the listing could not read: neither content nor size is known."""
    return [
        {
            "path": None,
            "relative_path": _json_text(entry.name_hint),
            "reason": "metadata-unavailable",
            "inode": entry.inode,
            "name_lossy": entry.name_lossy,
        }
        for entry in entries
        if entry.meta_type == "-" and classify_listing_entry(entry) == "size-unknown"
    ]


def _write_failures(stage: Path, failures: Sequence[Mapping[str, object]]) -> None:
    _write_json(
        stage / EXTRACTION_FAILURES_NAME,
        {
            "profile_version": GAP_RECOVERY_PROFILE_VERSION,
            "failure_count": len(failures),
            "reason_counts": _count_by(failures, "reason"),
            "failures": failures,
        },
    )


def run_extraction_gap_recovery(
    *,
    stage: Path,
    extract_dir: Path,
    image: ImageSource,
    offset_sector: int | None,
    sector_size: int = 512,
    stream_runner: StreamRunner,
    tsk_stderr: str | None = None,
    reuse_listing: bool = False,
    workers: int = 1,
    long_path_max_files: int = LONG_PATH_FALLBACK_MAX_FILES,
    long_path_max_bytes: int = LONG_PATH_FALLBACK_MAX_BYTES,
    ads_max_stream_bytes: int = ADS_STREAM_MAX_BYTES,
) -> dict[str, object]:
    """Run P14/P15/P17 after ``tsk_recover`` and return a compact summary."""
    warnings: list[str] = []
    commands: list[dict[str, object]] = []
    summary: dict[str, object] = {"profile_version": GAP_RECOVERY_PROFILE_VERSION, "stage_dir": str(stage)}

    failures: list[dict[str, object]] = []
    if tsk_stderr is not None:
        failures = record_tsk_recover_stderr(stage, extract_dir, tsk_stderr)
        summary["stderr_log"] = str(stage / TSK_RECOVER_STDERR_LOG_NAME)

    listing_path = stage / FLS_LISTING_NAME
    if not (reuse_listing and listing_path.is_file()):
        fls_command = ["fls", "-r", "-p", "-l", "-z", "UTC", *_offset_arguments(offset_sector, sector_size), *_image_arguments(image)]
        fls_result = stream_runner(fls_command, listing_path)
        commands.append({"purpose": "fls-coverage-listing", "command": list(fls_result.args), "returncode": fls_result.returncode,
                         "stderr_preview": str(fls_result.stderr or "")[:2000]})
        if "-z" not in fls_result.args:
            commands[-1]["environment"] = {"TZ": "UTC"}
        if fls_result.returncode != 0:
            warnings.append(f"fls -rpl failed (rc={fls_result.returncode}); coverage-gap recovery skipped")
            _write_json(stage / EXTRACTION_FAILURES_NAME, {"profile_version": GAP_RECOVERY_PROFILE_VERSION, "failures": failures})
            summary.update({"status": "failed", "failure_count": len(failures), "incomplete_copies": incomplete_copy_summary(failures),
                            "error": str(fls_result.stderr or "").strip()[:200] or f"fls {fls_result.returncode}",
                            "warnings": warnings, "commands": commands})
            _write_json(stage / GAP_RECOVERY_SUMMARY_NAME, summary)
            return summary
    summary["fls_listing"] = str(listing_path)

    entries = list(iter_fls_listing(listing_path))
    class_counts: dict[str, int] = {}
    for entry in entries:
        cls = classify_listing_entry(entry)
        class_counts[cls] = class_counts.get(cls, 0) + 1

    def read_file(entry: FlsEntry, target: Path) -> str:
        result = stream_runner(_icat_command(image, offset_sector, sector_size, str(entry.inode)), target)
        return "" if result.returncode == 0 else f"icat exit {result.returncode}"

    separated = separate_deleted_versions(entries, extract_dir=extract_dir, read_file=read_file, workers=workers)
    warnings.extend(separated.warnings)
    extracted = list(iter_extracted_files(extract_dir))
    of_one_version: list[ExtractedFile] = []
    set_apart: list[ExtractedFile] = []
    for item in extracted:
        known = item.relative_path in separated.deleted or normalize_relative_key(item.relative_path) in separated.mixed
        (set_apart if known else of_one_version).append(item)
    matches, unmatched = match_extracted_to_listing(of_one_version, entries)
    unmatched += set_apart
    deleted_content: Counter[str] = Counter()

    def deleted_rows() -> Iterator[dict[str, object]]:
        for row in deleted_log_rows(entries, unmatched, separated):
            deleted_content[str(row["content"])] += 1
            yield row

    deleted_count = write_deleted_log(stage, SOURCE_FLS, deleted_rows())
    match_counts = write_extraction_inode_map(stage, matches, unmatched)
    extracted_inodes = {entry.inode for entry, _method in matches.values()}

    _resolve_failure_inodes(failures, entries)
    add_incomplete_copies(failures, extracted, matches, entries, read_whole=separated.read_whole)
    without_metadata = _metadata_failures(entries)
    if without_metadata:
        failures.extend(without_metadata)
        warnings.append(
            f"{len(without_metadata)} listed file names have no readable metadata; size and content are unknown "
            f"({EXTRACTION_FAILURES_NAME}, reason metadata-unavailable)"
        )
    _write_failures(stage, failures)

    targets = select_long_path_targets(entries, extract_dir=extract_dir, failures=failures, extracted_inodes=extracted_inodes)
    long_payload = recover_long_path_files(
        targets,
        stage=stage,
        image=image,
        offset_sector=offset_sector,
        sector_size=sector_size,
        stream_runner=stream_runner,
        max_files=long_path_max_files,
        max_bytes=long_path_max_bytes,
        workers=workers,
    )
    warnings.extend(str(item) for item in long_payload["warnings"])
    zero_payload = build_zero_byte_listing(entries, stage=stage, extract_dir=extract_dir, extracted_inodes=extracted_inodes)
    ads_payload = recover_ads_streams(
        entries,
        stage=stage,
        image=image,
        offset_sector=offset_sector,
        sector_size=sector_size,
        stream_runner=stream_runner,
        max_stream_bytes=ads_max_stream_bytes,
        workers=workers,
    )
    warnings.extend(str(item) for item in ads_payload["warnings"])
    icat_failures = int(long_payload["failed_count"]) + sum(1 for row in ads_payload["streams"] if row.get("status") == "icat-failed")
    commands.append(
        {
            "purpose": "icat-gap-recovery",
            "command": _icat_command(image, offset_sector, sector_size, "<inode|inode-type-id>"),
            "returncode": 0 if icat_failures == 0 else 1,
            "invocation_count": int(long_payload["attempted_count"]) + sum(
                1 for row in ads_payload["streams"] if row.get("recovered_path")
            ),
            "failure_count": icat_failures,
        }
    )
    summary.update(
        {
            "status": "completed",
            "listing_class_counts": class_counts,
            "inode_map_match_counts": match_counts,
            "failure_count": len(failures),
            "failure_reason_counts": _count_by(failures, "reason"),
            "incomplete_copies": incomplete_copy_summary(failures),
            "unlisted_create_failures": sum(1 for row in failures if row.get("reason") == "create-failed" and row.get("inode") is None),
            "ntfs_metadata_not_extracted": any(entry.name_hint == "$MFT" for entry in entries)
            and not any(item.relative_path == "$MFT" for item in extracted),
            "long_path": {key: long_payload[key] for key in ("target_count", "attempted_count", "recovered_count", "recovered_bytes", "size_mismatch_count", "failed_count")},
            "zero_byte": {"count": zero_payload["count"], "skipped_present_on_disk": zero_payload["skipped_present_on_disk"]},
            "deleted_files": {
                "count": deleted_count,
                "content_counts": dict(deleted_content),
                "separated_path_count": separated.rewritten,
                "unseparated_path_count": len(separated.mixed),
            },
            "ads": {key: ads_payload[key] for key in ("stream_count", "recovered_count", "size_mismatch_count", "zone_identifier_count", "skipped_size_cap_count", "failed_count")},
            "outputs": {
                "extraction_failures": str(stage / EXTRACTION_FAILURES_NAME),
                "inode_map": str(stage / EXTRACTION_INODE_MAP_NAME),
                "long_path_map": str(stage / LONG_PATH_MAP_NAME),
                "zero_byte_listing": str(stage / ZERO_BYTE_LISTING_NAME),
                "ads_map": str(stage / ADS_MAP_NAME),
            },
            "warnings": warnings,
            "commands": commands,
        }
    )
    _write_json(stage / GAP_RECOVERY_SUMMARY_NAME, summary)
    return summary


def _count_by(rows: Iterable[Mapping[str, object]], key: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        value = str(row.get(key))
        counts[value] = counts.get(value, 0) + 1
    return counts
