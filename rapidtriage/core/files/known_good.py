"""Known-good hash feeds and the marking or hiding of matching files."""

from __future__ import annotations

import contextlib
import csv
import datetime as dt
import hashlib
import io
import json
import lzma
import re
import zipfile
import zlib
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from ..approved_inputs import approve_path, approved_parent_fd, open_in_directory
from ..hash_cache import compute_hashes_cached
from ..models import FileCandidate
from ..provider_progress import StageCancelled, stage_tick
from .scan_filters import FileScanError

DENISTING_GAP_ID = "visible-denisting"
DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES = 64 * 1024 * 1024
KNOWN_GOOD_HASH_ALGORITHMS = ("md5", "sha1", "sha256")
HASH_TOKEN_RE = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")
KNOWN_GOOD_FEED_TEXT_SUFFIXES = {".txt", ".hash", ".hashes", ".md5", ".sha1", ".sha256", ".csv", ".json"}
KNOWN_GOOD_FEED_FILE_SUFFIXES = {*KNOWN_GOOD_FEED_TEXT_SUFFIXES, ".zip"}
KNOWN_GOOD_ZIP_MAX_MEMBERS = 128
KNOWN_GOOD_ZIP_MAX_MEMBER_BYTES = DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
KNOWN_GOOD_ZIP_MAX_TOTAL_BYTES = DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES * 4
KNOWN_GOOD_ZIP_MAX_COMPRESSION_RATIO = 200
KNOWN_GOOD_CSV_HASH_FIELDS = {
    "md5": "md5",
    "sha1": "sha1",
    "sha": "sha1",
    "sha256": "sha256",
    "hash": "",
    "digest": "",
    "value": "",
}
NSRL_RDS_HEADER_FIELDS = {"sha1", "md5", "crc32", "filename", "filesize", "productcode", "opsystemcode", "specialcode"}
KNOWN_GOOD_SOURCE_FIELD_LIMIT = 160


def _parsed_feeds(
    paths: Sequence[str | Path], archived: Sequence[Mapping[str, object]] | None
) -> Iterator[tuple[Path, dict[str, object]]]:
    if archived is not None:
        # The archive folder is pinned once; each copy is opened relative to it.
        with contextlib.ExitStack() as pinned:
            folders: dict[Path, int | None] = {}
            for record in archived:
                source = Path(str(record["path"]))
                archive = Path(str(record["archived_copy"]))
                if archive.parent not in folders:
                    folders[archive.parent] = pinned.enter_context(approved_parent_fd(archive))
                folder_fd = folders[archive.parent]
                # Parse the same private bytes that were hashed: hash the pinned copy, then
                # rewind that descriptor for the parser (no second copy in memory or TMPDIR).
                expected = approve_path(archive, dir_fd=folder_fd)
                with open_in_directory(archive, folder_fd, expected) as stream:
                    digest = hashlib.sha256()
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                    if digest.hexdigest() != record["sha256"]:
                        raise FileScanError(f"archived known-good feed digest changed: {source}")
                    stream.seek(0)
                    parsed = _parse_known_good_stream(source, stream)
                yield source, parsed
        return
    for path in expand_known_good_hash_feed_paths(paths):
        if not path.exists():
            raise FileScanError(f"known-good hash feed not found: {path}")
        if not path.is_file():
            raise FileScanError(f"known-good hash feed is not a file: {path}")
        yield path, parse_known_good_hash_feed(path)


def load_known_good_hash_feeds(
    paths: Sequence[str | Path], *, archived: Sequence[Mapping[str, object]] | None = None
) -> dict[str, object]:
    """Load analyst-provided known-good hash feeds without requiring a full NSRL install."""

    index: dict[str, set[str]] = {algorithm: set() for algorithm in KNOWN_GOOD_HASH_ALGORITHMS}
    source_index: dict[str, dict[str, dict[str, object]]] = {algorithm: {} for algorithm in KNOWN_GOOD_HASH_ALGORITHMS}
    feed_paths: list[Path] = []
    feed_summaries: list[dict[str, object]] = []
    duplicate_count = 0
    rejected_token_count = 0
    malicious: set[tuple[str, str]] = set()

    for feed_path, parsed_feed in _parsed_feeds(paths, archived):
        feed_paths.append(feed_path)
        before_count = sum(len(values) for values in index.values())
        raw_records = parsed_feed["records"]
        accepted_for_feed = 0
        rejected_for_feed = 0
        duplicates_for_feed = 0
        # WHY: NIST RDS format, FILE record: SpecialCode M marks a malicious file; no feed can make them known good.
        malicious_in_feed = nsrl_malicious_hashes(raw_records)
        malicious |= malicious_in_feed
        for algorithm, value in malicious_in_feed:
            index[algorithm].discard(value)
            source_index[algorithm].pop(value, None)
        for record in raw_records:
            if not isinstance(record, Mapping):
                rejected_for_feed += 1
                continue
            normalized = normalize_known_good_hash(str(record.get("token") or ""))
            if normalized is None:
                rejected_for_feed += 1
                continue
            algorithm, value = normalized
            if normalized in malicious:
                continue
            if value in index[algorithm]:
                duplicates_for_feed += 1
                continue
            index[algorithm].add(value)
            source = record.get("source")
            if isinstance(source, Mapping):
                source_index[algorithm][value] = dict(source)
            accepted_for_feed += 1
        after_count = sum(len(values) for values in index.values())
        duplicate_count += duplicates_for_feed
        rejected_token_count += rejected_for_feed
        feed_summary = {
            "path": str(feed_path),
            "format": parsed_feed["format"],
            "header_fields": parsed_feed["header_fields"],
            "hash_column_fields": parsed_feed["hash_column_fields"],
            "row_count": parsed_feed["row_count"],
            "nsrl_rds_header_detected": parsed_feed["nsrl_rds_header_detected"],
            "accepted_hash_count": accepted_for_feed,
            "duplicate_hash_count": duplicates_for_feed,
            "rejected_token_count": rejected_for_feed,
            "malicious_hash_count": len(malicious_in_feed),
            "cumulative_hash_count_before": before_count,
            "cumulative_hash_count_after": after_count,
        }
        for extra_key in (
            "archive_member_count",
            "parsed_archive_member_count",
            "skipped_archive_member_count",
            "archive_members",
            "skipped_archive_members",
        ):
            if extra_key in parsed_feed:
                feed_summary[extra_key] = parsed_feed[extra_key]
        feed_summaries.append(feed_summary)

    return {
        "hashes": index,
        "hash_sources": source_index,
        "feed_paths": feed_paths,
        "feed_summaries": feed_summaries,
        "duplicate_count": duplicate_count,
        "rejected_token_count": rejected_token_count,
    }


def nsrl_malicious_hashes(records: Sequence[object]) -> set[tuple[str, str]]:
    """``(algorithm, hash)`` of every NSRL file that a row marks malicious (SpecialCode M), whatever its other rows say."""
    marked = set()
    for record in records:
        source = record.get("source") if isinstance(record, Mapping) else None
        if isinstance(source, Mapping) and str(source.get("nsrl_special_code") or "").strip().upper() == "M":
            normalized = normalize_known_good_hash(str(record.get("token") or ""))  # type: ignore[union-attr]
            if normalized is not None:
                marked.add(normalized)
    return marked


def expand_known_good_hash_feed_paths(paths: Sequence[str | Path]) -> list[Path]:
    expanded: list[Path] = []
    for raw_path in paths:
        feed_path = Path(raw_path).expanduser().resolve()
        if feed_path.is_dir():
            for child in sorted(feed_path.rglob("*")):
                if child.is_file() and child.suffix.lower() in KNOWN_GOOD_FEED_FILE_SUFFIXES:
                    expanded.append(child)
        else:
            expanded.append(feed_path)
    return expanded


def build_known_good_index_payload(paths: Sequence[str | Path]) -> dict[str, object]:
    known_good_index = load_known_good_hash_feeds(paths)
    records: list[dict[str, object]] = []
    raw_hashes = known_good_index.get("hashes", {})
    raw_sources = known_good_index.get("hash_sources", {})
    hashes = raw_hashes if isinstance(raw_hashes, Mapping) else {}
    sources = raw_sources if isinstance(raw_sources, Mapping) else {}
    hash_counts: dict[str, int] = {}
    for algorithm in KNOWN_GOOD_HASH_ALGORITHMS:
        values = sorted(str(value) for value in hashes.get(algorithm, set()))
        hash_counts[algorithm] = len(values)
        source_for_algorithm = sources.get(algorithm, {}) if isinstance(sources.get(algorithm, {}), Mapping) else {}
        for value in values:
            source_detail = source_for_algorithm.get(value, {}) if isinstance(source_for_algorithm, Mapping) else {}
            record: dict[str, object] = {
                "algorithm": algorithm,
                "token": value,
                "hash": value,
            }
            if isinstance(source_detail, Mapping) and source_detail:
                record["source_detail"] = dict(source_detail)
            records.append(record)
    summary = {
        "feed_count": len(known_good_index.get("feed_paths", [])),
        "record_count": len(records),
        "known_good_hash_counts_by_algorithm": hash_counts,
        "duplicate_feed_hash_count": int(known_good_index.get("duplicate_count", 0)),
        "rejected_feed_token_count": int(known_good_index.get("rejected_token_count", 0)),
        "nsrl_rds_feed_count": sum(
            1
            for item in known_good_index.get("feed_summaries", [])
            if isinstance(item, Mapping)
            and (item.get("format") == "nsrl-rds-csv" or (item.get("format") == "zip" and item.get("nsrl_rds_header_detected")))
        ),
        "nsrl_rds_row_count": sum(
            int(item.get("row_count") or 0)
            for item in known_good_index.get("feed_summaries", [])
            if isinstance(item, Mapping)
            and (item.get("format") == "nsrl-rds-csv" or (item.get("format") == "zip" and item.get("nsrl_rds_header_detected")))
        ),
        "zip_feed_count": sum(
            1 for item in known_good_index.get("feed_summaries", []) if isinstance(item, Mapping) and item.get("format") == "zip"
        ),
        "zip_parsed_member_count": sum(
            int(item.get("parsed_archive_member_count") or 0)
            for item in known_good_index.get("feed_summaries", [])
            if isinstance(item, Mapping) and item.get("format") == "zip"
        ),
        "zip_skipped_member_count": sum(
            int(item.get("skipped_archive_member_count") or 0)
            for item in known_good_index.get("feed_summaries", [])
            if isinstance(item, Mapping) and item.get("format") == "zip"
        ),
    }
    core = {
        "command": "known-good-index",
        "profile_version": "known-good-index-v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "summary": summary,
        "feed_paths": [str(path) for path in known_good_index.get("feed_paths", [])],
        "feed_summaries": known_good_index.get("feed_summaries", []),
        "records": records,
        "usage": {
            "files": "rapidtriage files <case-root> --known-good-hash-feed <known-good-index.json>",
            "run": "rapidtriage run <case-root> --known-good-hash-feed <known-good-index.json>",
            "search": "rapidtriage search <run-output> -k <keyword> --hide-known-good",
        },
        "limitations": [
            "This is a local normalized index builder; it does not download or update the full NSRL database.",
            "Use organization-approved NSRL/RDS source files and preserve this index with the case validation bundle.",
            "Large public NSRL releases should be benchmarked on release hardware before claiming commercial-scale performance.",
        ],
    }
    return {**core, "manifest_hash": hashlib.sha256(json.dumps(core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()}


def parse_known_good_hash_feed(path: Path) -> dict[str, object]:
    with path.open("rb") as stream:
        return _parse_known_good_stream(path, stream)


def _feed_text(data: bytes) -> str:
    # WHY: PowerShell's ">" and Export-Csv -Encoding Unicode write UTF-16 with a byte order mark; read as UTF-8 no hash in it is found.
    return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", errors="replace")


def _parse_known_good_stream(path: Path, stream: BinaryIO) -> dict[str, object]:
    """Parse the open feed while retaining its supplied name and source metadata."""
    suffix = path.suffix.lower()
    if suffix == ".zip":
        return parse_known_good_zip_feed(path, stream)
    if suffix == ".json":
        data = json.loads(_feed_text(stream.read()))
        records: list[dict[str, object]] = []
        if isinstance(data, Mapping) and data.get("profile_version") == "known-good-index-v1" and isinstance(data.get("records"), list):
            for item in data.get("records", []):
                if not isinstance(item, Mapping):
                    continue
                token = str(item.get("token") or item.get("hash") or item.get("value") or "")
                source_detail = item.get("source_detail")
                source = dict(source_detail) if isinstance(source_detail, Mapping) else known_good_feed_source(path, feed_format="json-index")
                records.append({"token": token, "source": source})
        else:
            collect_hash_records_from_json(
                data,
                records,
                source=known_good_feed_source(path, feed_format="json"),
            )
        return {
            "records": records,
            "format": "json-index" if isinstance(data, Mapping) and data.get("profile_version") == "known-good-index-v1" else "json",
            "header_fields": [],
            "hash_column_fields": [],
            "row_count": len(records) if isinstance(data, Mapping) and data.get("profile_version") == "known-good-index-v1" else 0,
            "nsrl_rds_header_detected": False,
        }
    text = _feed_text(stream.read())
    if suffix == ".csv":
        return parse_known_good_csv_text(path, text)
    header = next(csv.reader(io.StringIO(text, newline="")), [])
    if is_nsrl_rds_csv_headers(header):
        return parse_known_good_csv_text(path, text)
    records = [
        {"token": token, "source": known_good_feed_source(path, feed_format="text")}
        for token in HASH_TOKEN_RE.findall(text)
    ]
    return {
        "records": records,
        "format": "text",
        "header_fields": [],
        "hash_column_fields": [],
        "row_count": 0,
        "nsrl_rds_header_detected": False,
    }


def parse_known_good_zip_feed(path: Path, stream: BinaryIO | None = None) -> dict[str, object]:
    records: list[dict[str, object]] = []
    header_fields: list[str] = []
    hash_column_fields: list[str] = []
    row_count = 0
    nsrl_detected = False
    archive_members: list[dict[str, object]] = []
    skipped_members: list[dict[str, object]] = []
    total_uncompressed = 0
    parsed_count = 0

    try:
        with zipfile.ZipFile(stream if stream is not None else path) as archive:
            for index, info in enumerate(archive.infolist()):
                if index >= KNOWN_GOOD_ZIP_MAX_MEMBERS:
                    skipped_members.append(
                        {
                            "member": info.filename,
                            "reason": "member-count-limit",
                            "max_members": KNOWN_GOOD_ZIP_MAX_MEMBERS,
                        }
                    )
                    continue
                if info.is_dir():
                    continue
                member_name = info.filename
                member_path = PurePosixPath(member_name)
                suffix = member_path.suffix.lower()
                if suffix not in KNOWN_GOOD_FEED_TEXT_SUFFIXES:
                    skipped_members.append({"member": member_name, "reason": "unsupported-member-suffix"})
                    continue
                if member_path.is_absolute() or ".." in member_path.parts or "\\" in member_name:
                    skipped_members.append({"member": member_name, "reason": "unsafe-member-path"})
                    continue
                if info.file_size > KNOWN_GOOD_ZIP_MAX_MEMBER_BYTES:
                    skipped_members.append(
                        {
                            "member": member_name,
                            "reason": "member-size-limit",
                            "size": info.file_size,
                            "max_member_bytes": KNOWN_GOOD_ZIP_MAX_MEMBER_BYTES,
                        }
                    )
                    continue
                if total_uncompressed + info.file_size > KNOWN_GOOD_ZIP_MAX_TOTAL_BYTES:
                    skipped_members.append(
                        {
                            "member": member_name,
                            "reason": "archive-total-size-limit",
                            "size": info.file_size,
                            "max_total_bytes": KNOWN_GOOD_ZIP_MAX_TOTAL_BYTES,
                        }
                    )
                    continue
                compression_ratio = info.file_size / max(info.compress_size, 1)
                if compression_ratio > KNOWN_GOOD_ZIP_MAX_COMPRESSION_RATIO:
                    skipped_members.append(
                        {
                            "member": member_name,
                            "reason": "compression-ratio-limit",
                            "compression_ratio": round(compression_ratio, 2),
                            "max_compression_ratio": KNOWN_GOOD_ZIP_MAX_COMPRESSION_RATIO,
                        }
                    )
                    continue
                try:
                    parsed = parse_known_good_member_text(path, member_name, suffix, _feed_text(archive.read(info)))
                except NotImplementedError:
                    raise
                except (ValueError, RuntimeError, EOFError, zlib.error, lzma.LZMAError) as exc:
                    # WHY: an encrypted, damaged or non-JSON ZIP member has no hashes to compare; it is listed, not counted as read.
                    skipped_members.append({"member": member_name, "reason": "unreadable-member", "error": type(exc).__name__})
                    continue
                total_uncompressed += info.file_size
                records.extend(parsed["records"])
                row_count += int(parsed.get("row_count") or 0)
                nsrl_detected = nsrl_detected or bool(parsed.get("nsrl_rds_header_detected"))
                for field in parsed.get("header_fields", []):
                    if str(field) not in header_fields:
                        header_fields.append(str(field))
                for field in parsed.get("hash_column_fields", []):
                    if str(field) not in hash_column_fields:
                        hash_column_fields.append(str(field))
                parsed_count += 1
                archive_members.append(
                    {
                        "member": member_name,
                        "format": parsed["format"],
                        "size": info.file_size,
                        "row_count": parsed.get("row_count", 0),
                        "record_count": len(parsed["records"]),
                        "nsrl_rds_header_detected": parsed.get("nsrl_rds_header_detected", False),
                    }
                )
    except (NotImplementedError, UnicodeDecodeError, zipfile.BadZipFile) as exc:
        raise FileScanError(f"known-good ZIP feed is not readable: {path}: {exc}") from exc

    return {
        "records": records,
        "format": "zip",
        "header_fields": header_fields,
        "hash_column_fields": hash_column_fields,
        "row_count": row_count,
        "nsrl_rds_header_detected": nsrl_detected,
        "archive_member_count": len(archive_members) + len(skipped_members),
        "parsed_archive_member_count": parsed_count,
        "skipped_archive_member_count": len(skipped_members),
        "archive_members": archive_members[:20],
        "skipped_archive_members": skipped_members[:20],
    }


def parse_known_good_member_text(path: Path, archive_member: str, suffix: str, text: str) -> dict[str, object]:
    if suffix == ".json":
        data = json.loads(text)
        records: list[dict[str, object]] = []
        collect_hash_records_from_json(
            data,
            records,
            source=known_good_feed_source(path, feed_format="json", archive_member=archive_member),
        )
        return {
            "records": records,
            "format": "json",
            "header_fields": [],
            "hash_column_fields": [],
            "row_count": 0,
            "nsrl_rds_header_detected": False,
        }
    header = next(csv.reader(io.StringIO(text, newline="")), [])
    if suffix == ".csv" or is_nsrl_rds_csv_headers(header):
        return parse_known_good_csv_text(path, text, archive_member=archive_member)
    records = [
        {"token": token, "source": known_good_feed_source(path, feed_format="text", archive_member=archive_member)}
        for token in HASH_TOKEN_RE.findall(text)
    ]
    return {
        "records": records,
        "format": "text",
        "header_fields": [],
        "hash_column_fields": [],
        "row_count": 0,
        "nsrl_rds_header_detected": False,
    }


def parse_known_good_csv_text(path: Path, text: str, *, archive_member: str | None = None) -> dict[str, object]:
    records = []
    reader = csv.DictReader(io.StringIO(text, newline=""))
    header_fields = [str(field or "") for field in (reader.fieldnames or [])]
    hash_column_fields: list[str] = []
    row_count = 0
    feed_format = "nsrl-rds-csv" if is_nsrl_rds_csv_headers(header_fields) else "csv"
    for row_number, row in enumerate(reader, start=2):
        row_count += 1
        for key, value in row.items():
            algorithm_hint = known_good_csv_hash_algorithm(key)
            if algorithm_hint is None:
                continue
            field_name = str(key or "")
            if field_name and field_name not in hash_column_fields:
                hash_column_fields.append(field_name)
            for token in HASH_TOKEN_RE.findall(value or ""):
                records.append(
                    {
                        "token": token,
                        "source": known_good_feed_source(
                            path,
                            feed_format=feed_format,
                            row=row,
                            row_number=row_number,
                            hash_column=field_name,
                            archive_member=archive_member,
                        ),
                    }
                )
    if not records:
        for token in HASH_TOKEN_RE.findall(text):
            records.append(
                {
                    "token": token,
                    "source": known_good_feed_source(path, feed_format="csv", archive_member=archive_member),
                }
            )
    return {
        "records": records,
        "format": feed_format,
        "header_fields": header_fields,
        "hash_column_fields": hash_column_fields,
        "row_count": row_count,
        "nsrl_rds_header_detected": feed_format == "nsrl-rds-csv",
    }


def collect_hash_records_from_json(value: object, records: list[dict[str, object]], *, source: Mapping[str, object]) -> None:
    if isinstance(value, str):
        for token in HASH_TOKEN_RE.findall(value):
            records.append({"token": token, "source": dict(source)})
        return
    if isinstance(value, Mapping):
        for item in value.values():
            collect_hash_records_from_json(item, records, source=source)
        return
    if isinstance(value, list):
        for item in value:
            collect_hash_records_from_json(item, records, source=source)


def normalize_known_good_csv_header(value: object) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def known_good_csv_hash_algorithm(header: object) -> str | None:
    normalized = normalize_known_good_csv_header(header)
    if normalized in KNOWN_GOOD_CSV_HASH_FIELDS:
        return KNOWN_GOOD_CSV_HASH_FIELDS[normalized]
    return None


def is_nsrl_rds_csv_headers(header_fields: Sequence[object]) -> bool:
    normalized = {normalize_known_good_csv_header(field) for field in header_fields}
    return {"sha1", "md5", "filename", "productcode"}.issubset(normalized) or len(normalized & NSRL_RDS_HEADER_FIELDS) >= 6


def known_good_feed_source(
    path: Path,
    *,
    feed_format: str,
    row: Mapping[str, str] | None = None,
    row_number: int | None = None,
    hash_column: str | None = None,
    archive_member: str | None = None,
) -> dict[str, object]:
    source: dict[str, object] = {
        "source": "analyst-known-good-feed",
        "feed_name": path.name,
        "feed_path": str(path),
        "feed_format": feed_format,
    }
    if archive_member:
        source["archive_member"] = archive_member
        source["feed_container_format"] = "zip"
    if row_number is not None:
        source["row_number"] = row_number
    if hash_column:
        source["hash_column"] = hash_column
    if row and feed_format == "nsrl-rds-csv":
        nsrl_fields = {
            "nsrl_file_name": csv_row_value(row, "FileName"),
            "nsrl_file_size": csv_row_value(row, "FileSize"),
            "nsrl_product_code": csv_row_value(row, "ProductCode"),
            "nsrl_os_code": csv_row_value(row, "OpSystemCode"),
            "nsrl_special_code": csv_row_value(row, "SpecialCode"),
        }
        for key, value in nsrl_fields.items():
            if value:
                source[key] = bounded_source_value(value)
    return source


def csv_row_value(row: Mapping[str, str], wanted_header: str) -> str:
    wanted = normalize_known_good_csv_header(wanted_header)
    for key, value in row.items():
        if normalize_known_good_csv_header(key) == wanted:
            return value or ""
    return ""


def bounded_source_value(value: object) -> str:
    text = str(value or "").strip()
    if len(text) <= KNOWN_GOOD_SOURCE_FIELD_LIMIT:
        return text
    return text[:KNOWN_GOOD_SOURCE_FIELD_LIMIT] + "...[truncated]"


def normalize_known_good_hash(value: str) -> tuple[str, str] | None:
    token = value.strip().lower()
    if len(token) == 32 and all(char in "0123456789abcdef" for char in token):
        return "md5", token
    if len(token) == 40 and all(char in "0123456789abcdef" for char in token):
        return "sha1", token
    if len(token) == 64 and all(char in "0123456789abcdef" for char in token):
        return "sha256", token
    return None


def apply_known_good_hash_profile(
    candidates: Sequence[FileCandidate],
    *,
    known_good_index: Mapping[str, object],
    hide_known_good: bool,
    max_hash_bytes: int,
) -> dict[str, object]:
    if max_hash_bytes < 0:
        raise FileScanError("known-good max hash bytes must be >= 0")

    raw_hash_index = known_good_index.get("hashes", {})
    if not isinstance(raw_hash_index, Mapping):
        raw_hash_index = {}
    raw_source_index = known_good_index.get("hash_sources", {})
    if not isinstance(raw_source_index, Mapping):
        raw_source_index = {}
    known_good_hashes = {algorithm: set(raw_hash_index.get(algorithm, set())) for algorithm in KNOWN_GOOD_HASH_ALGORITHMS}
    known_good_sources = {
        algorithm: dict(raw_source_index.get(algorithm, {})) if isinstance(raw_source_index.get(algorithm, {}), Mapping) else {}
        for algorithm in KNOWN_GOOD_HASH_ALGORITHMS
    }
    configured = any(known_good_hashes.values())
    visible_candidates: list[FileCandidate] = []
    candidate_payloads: list[dict[str, object]] = []
    suppressed_candidates: list[dict[str, object]] = []
    match_count = 0
    skipped_large_count = 0
    hashed_candidate_count = 0

    for checked, candidate in enumerate(candidates):
        candidate_payload = candidate.to_dict()
        known_good_match: dict[str, object] | None = None
        if configured:
            if stage_tick("알려진 정상 파일 해시 비교 중 · 파일", checked, len(candidates)):
                candidate_payload["known_good_status"] = "not-checked-cancelled"
            elif int(candidate.size) > max_hash_bytes:
                skipped_large_count += 1
                candidate_payload["known_good_status"] = "not-checked-size-limit"
            else:
                try:
                    hashes = compute_hashes_cached(Path(candidate.path))
                except StageCancelled:
                    candidate_payload["known_good_status"] = "not-checked-cancelled"
                except OSError as exc:
                    candidate_payload["known_good_status"] = "hash-error"
                    candidate_payload["known_good_error"] = exc.__class__.__name__
                else:
                    hashed_candidate_count += 1
                    known_good_match = first_known_good_hash_match(
                        hashes,
                        known_good_hashes,
                        known_good_sources=known_good_sources,
                    )
                    if known_good_match:
                        match_count += 1
                        candidate_payload["known_good_status"] = "known-good-feed-match"
                        candidate_payload["known_good_match"] = known_good_match
                        candidate_payload["report_suppression_status"] = (
                            "suppressed-known-good" if hide_known_good else "candidate-known-good-reviewable"
                        )
                        candidate_payload["analyst_review_required"] = not hide_known_good
                    else:
                        candidate_payload["known_good_status"] = "not-known-good"
        else:
            candidate_payload["known_good_status"] = "not-configured"

        if known_good_match and hide_known_good:
            suppressed_candidates.append(
                {
                    "path": candidate.path,
                    "name": candidate.name,
                    "size": candidate.size,
                    "modified_at": candidate.modified_at,
                    "known_good_match": known_good_match,
                    "suppression_reason": "analyst-enabled-known-good-feed-match",
                    "source_viewer_locator": {
                        "source": "files",
                        "path": candidate.path,
                        "viewer": "file-metadata",
                    },
                }
            )
            continue
        visible_candidates.append(candidate)
        candidate_payloads.append(candidate_payload)

    suppressed_candidates_truncated = len(suppressed_candidates) > 200
    suppressed_head = suppressed_candidates[:200]
    feed_summaries = list(known_good_index.get("feed_summaries", []))
    feed_format_counts: dict[str, int] = {}
    nsrl_rds_feed_count = 0
    nsrl_rds_row_count = 0
    for summary in feed_summaries:
        if not isinstance(summary, Mapping):
            continue
        feed_format = str(summary.get("format") or "unknown")
        feed_format_counts[feed_format] = feed_format_counts.get(feed_format, 0) + 1
        if feed_format == "nsrl-rds-csv":
            nsrl_rds_feed_count += 1
            nsrl_rds_row_count += int(summary.get("row_count") or 0)
    profile_core = {
        "profile": "known-good-hash-suppression-v1",
        "profile_version": "known-good-hash-suppression-v1",
        "capability_id": "denisting-nsrl-whitelist",
        "commercial_gap_ids": [DENISTING_GAP_ID],
        "configured": configured,
        "hide_known_good": hide_known_good,
        "max_hash_bytes": max_hash_bytes,
        "candidate_count": len(candidates),
        "visible_candidate_count": len(visible_candidates),
        "hashed_candidate_count": hashed_candidate_count,
        "known_good_hash_count": sum(len(values) for values in known_good_hashes.values()),
        "known_good_hash_counts_by_algorithm": {
            algorithm: len(known_good_hashes[algorithm]) for algorithm in KNOWN_GOOD_HASH_ALGORITHMS
        },
        "feed_count": len(known_good_index.get("feed_paths", [])),
        "feed_format_counts": feed_format_counts,
        "nsrl_rds_feed_count": nsrl_rds_feed_count,
        "nsrl_rds_row_count": nsrl_rds_row_count,
        "feed_summaries": feed_summaries,
        "duplicate_feed_hash_count": int(known_good_index.get("duplicate_count", 0)),
        "rejected_feed_token_count": int(known_good_index.get("rejected_token_count", 0)),
        "match_count": match_count,
        "suppressed_count": len(suppressed_candidates) if hide_known_good else 0,
        "skipped_large_count": skipped_large_count,
        "suppressed_candidates_truncated": suppressed_candidates_truncated,
        "policy": {
            "default_behavior": "mark-known-good-without-hiding",
            "hide_behavior": "hide only when --hide-known-good is explicitly provided",
            "scope": "analyst-supplied TXT/CSV/JSON MD5/SHA1/SHA256 feeds plus NSRL RDS CSV hash columns",
            "legal_review_note": "Known-good suppression reduces triage noise but does not prove irrelevance by itself.",
        },
        "limitations": [
            "Bundled NSRL database download/update workflow is not implemented; analysts must supply a trusted local feed.",
            "Files larger than max_hash_bytes are skipped to avoid surprise long-running scans.",
            "Hash-based known-good checks cannot identify modified-but-benign files without a trusted feed match.",
        ],
        "source_viewer_contract": {
            "candidate_field": "known_good_match",
            "suppressed_list": "known_good_suppressed_candidates",
            "review_action": "toggle --hide-known-good off when the analyst needs to inspect suppressed rows",
            "source_traceability": "known_good_match.source_detail records feed, row, hash column, and NSRL metadata when available",
        },
        "commercial_claim_allowed": False,
    }
    profile_hash = hashlib.sha256(json.dumps(profile_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    return {
        "visible_candidates": visible_candidates,
        "candidate_payloads": candidate_payloads,
        "suppressed_candidates": suppressed_head,
        "profile": {**profile_core, "profile_hash": profile_hash},
    }


def first_known_good_hash_match(
    hashes: Mapping[str, str],
    known_good_hashes: Mapping[str, set[str]],
    *,
    known_good_sources: Mapping[str, Mapping[str, Mapping[str, object]]] | None = None,
) -> dict[str, object] | None:
    source_index = known_good_sources or {}
    for algorithm in KNOWN_GOOD_HASH_ALGORITHMS:
        value = hashes.get(algorithm, "").lower()
        if value and value in known_good_hashes.get(algorithm, set()):
            source_detail = source_index.get(algorithm, {}).get(value, {})
            match: dict[str, object] = {
                "algorithm": algorithm,
                "value": value,
                "source": "analyst-known-good-feed",
                "classification": "known-good",
                "confidence": "hash-exact",
            }
            if source_detail:
                match["source_detail"] = dict(source_detail)
                match["feed_name"] = str(source_detail.get("feed_name") or "")
                match["feed_format"] = str(source_detail.get("feed_format") or "")
            return match
    return None
