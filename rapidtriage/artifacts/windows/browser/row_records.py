"""Per-row browser records and evidence file openers."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path

from ....core.collector_errors import classify_collector_error
from ....core.evidence_json import evidence_json
from ....core.models import ArtifactRecord
from ....core.sqlite_snapshot import SqliteSourceChangedError, sqlite_snapshot_reference
from ....core.unread_evidence import note_damaged_start
from ..._coverage import damaged_start_text
from ..._shared import JSON_READ_ERRORS
from ..common import open_sqlite_snapshot
from .constants import PARSER_VERSION
from .values import SQLITE_HEADER

# ---------------------------------------------------------------------------
# parser-quality-r1: per-row Chromium/Firefox profile parsers.
#
# The profile summary records above stay as they are; these helpers expand the
# profile into one ArtifactRecord per visit, URL, download, search term,
# cookie, saved login, autofill entry, bookmark, shortcut, top site, session
# navigation and extension.  Every row carries a top-level ``timestamp`` (the
# artifact's own time, never a host mtime) plus ``timestamp_kind``.  Secret
# values (cookie values, passwords, card numbers, CVCs, tokens) are never read
# into a row; only their presence is recorded.
# ---------------------------------------------------------------------------

BROWSER_ROW_PARSER = "browser-profile-rows-v1"
BROWSER_NULL_FILL_RATIO = 0.5


class BrowserRowContext:
    __slots__ = ("browser", "profile", "provider", "user")

    def __init__(self, *, provider: str, user: str, browser: str, profile: str) -> None:
        self.provider = provider
        self.user = user
        self.browser = browser
        self.profile = profile


def browser_row_record(
    context: BrowserRowContext,
    artifact_type: str,
    source_path: Path,
    *,
    timestamp: str | None,
    timestamp_kind: str,
    fields: Mapping[str, object],
    source_table: str = "",
    source_row_id: object = None,
    timestamp_basis: str = "UTC",
) -> ArtifactRecord:
    details: dict[str, object] = {
        "parser": BROWSER_ROW_PARSER,
        "parser_version": PARSER_VERSION,
        "coverage_status": "parsed",
        "user": context.user,
        "browser": context.browser,
        "profile": context.profile,
        "timestamp": timestamp,
        "timestamp_kind": timestamp_kind if timestamp else "",
        "timestamp_timezone": timestamp_basis if timestamp else "",
        "source_path": str(source_path),
        "source_table": source_table,
        "source_row_id": source_row_id,
    }
    details.update(fields)
    return ArtifactRecord(
        provider=context.provider,
        artifact_type=artifact_type,
        path=str(source_path),
        supported=True,
        details=details,
    )


class DownloadsUnreadableError(sqlite3.DatabaseError):
    """The downloads of a history database could not be read; its visits could."""

    def __init__(self, cause: sqlite3.DatabaseError) -> None:
        super().__init__(str(cause))
        if (code := getattr(cause, "sqlite_errorcode", None)) is not None:
            self.sqlite_errorcode = code


class DownloadChainsUnreadableError(DownloadsUnreadableError):
    """The redirect chains are unreadable independently of the downloads table."""


def readable_downloads(read: Callable[[], list[dict[str, object]]], errors: list[Exception]) -> list[dict[str, object]]:
    try:
        return read()
    except sqlite3.DatabaseError as exc:
        # WHY: evidence: a damaged page of the download tables leaves the visit tables of the same file readable.
        errors.append(DownloadsUnreadableError(exc))
        return []


def sqlite_failure_reason(error: Exception) -> str:
    if isinstance(error, DownloadChainsUnreadableError):
        return "다운로드 주소 경로(downloads_url_chains)를 읽지 못함"
    if isinstance(error, DownloadsUnreadableError):
        return "방문 기록은 읽었으나 다운로드 기록은 읽지 못함"
    if isinstance(error, JSON_READ_ERRORS):
        return "다운로드 metaData JSON 파싱 실패"
    return "changed during collection" if isinstance(error, SqliteSourceChangedError) else "SQLite 스냅숏/질의 실패"


def browser_parse_error_record(
    context: BrowserRowContext, source_path: Path, *, reason: str, error: BaseException | None = None, damaged_start: bool = False
) -> ArtifactRecord:
    """``reason`` is the Korean explanation; ``reason_code`` is decided here from the exception
    (a missing or locked file is not a corrupt one), absent when no exception was raised."""
    details: dict[str, object] = {
        "parser": BROWSER_ROW_PARSER,
        "parser_version": PARSER_VERSION,
        "coverage_status": "parser-error",
        "parser_error": True,
        "user": context.user,
        "browser": context.browser,
        "profile": context.profile,
        "source_path": str(source_path),
        "reason": reason,
        "error_type": type(error).__name__ if error is not None else "",
        "error_message": str(error) if error is not None else "",
        "timestamp": None,
        "timestamp_kind": "",
    }
    if error is not None:
        details["reason_code"] = classify_collector_error(error)
    if damaged_start:
        details.update({"collection_status": "unreadable-partial", "reason_ko": damaged_start_text(source_path)})
    return ArtifactRecord(
        provider=context.provider,
        artifact_type="browser-parse-error",
        path=str(source_path),
        supported=True,
        details=details,
    )


def unreadable_part_records(context: BrowserRowContext, source_path: Path, errors: Iterable[Exception]) -> list[ArtifactRecord]:
    return [browser_parse_error_record(context, source_path, reason=sqlite_failure_reason(error), error=error) for error in errors]


def browser_acquisition_anomaly_record(
    context: BrowserRowContext, source_path: Path, *, anomaly: str, reason: str, fields: Mapping[str, object]
) -> ArtifactRecord:
    return browser_row_record(
        context,
        "browser-acquisition-anomaly",
        source_path,
        timestamp=None,
        timestamp_kind="",
        fields={"anomaly": anomaly, "reason": reason, "coverage_status": "acquisition-anomaly", **fields},
    )


def null_fill_profile(path: Path) -> dict[str, object] | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if not data:
        return {"size": 0, "null_bytes": 0, "null_ratio": 0.0, "null_filled": False}
    null_bytes = data.count(0)
    ratio = null_bytes / len(data)
    return {
        "size": len(data),
        "null_bytes": null_bytes,
        "null_ratio": round(ratio, 6),
        "null_filled": ratio >= BROWSER_NULL_FILL_RATIO,
        "data": data,
    }


def browser_sqlite_rows(
    context: BrowserRowContext,
    path: Path,
    errors: list[ArtifactRecord],
    reader,
) -> list[ArtifactRecord]:
    """Open an evidence SQLite through the private snapshot and run ``reader``.

    Snapshot or SQLite failures are recorded as ``browser-parse-error`` rows
    rather than silently returning an empty list."""

    resolved = path.resolve()
    try:
        with path.open("rb") as handle:
            header = handle.read(len(SQLITE_HEADER))
    except OSError as exc:
        errors.append(browser_parse_error_record(context, resolved, reason="파일을 읽을 수 없음", error=exc))
        return []
    if not header:
        return []
    if header != SQLITE_HEADER:
        profile = null_fill_profile(path)
        if profile and profile["null_filled"]:
            errors.append(
                browser_acquisition_anomaly_record(
                    context,
                    resolved,
                    anomaly="null-filled-file",
                    reason="SQLite 파일이 NULL 바이트로 채워져 있음(취득 이상 의심)",
                    fields={key: value for key, value in profile.items() if key != "data"},
                )
            )
        else:
            errors.append(browser_parse_error_record(context, resolved, reason="SQLite 헤더가 아님", damaged_start=True))
        note_damaged_start(resolved)
        return []
    provenance: dict[str, object] = {}
    try:
        with open_sqlite_snapshot(path, provenance=provenance) as connection:
            records = reader(connection, resolved)
        # Rows that exist only in the WAL are not covered by the database hash;
        # every row names the file set (database + WAL) it was read from.
        snapshot = sqlite_snapshot_reference(provenance)
        for record in records:
            if isinstance(record.details, dict) and snapshot:
                record.details.setdefault("source_snapshot_id", snapshot["snapshot_id"])
                record.details.setdefault("source_snapshot_files", snapshot["files"])
                if journal := snapshot.get("rollback_journal"):
                    record.details.setdefault("source_rollback_journal", journal)
        return records
    except (sqlite3.DatabaseError, OSError) as exc:
        errors.append(
            browser_parse_error_record(context, resolved, reason=sqlite_failure_reason(exc), error=exc)
        )
        return []


def read_profile_json(
    context: BrowserRowContext, path: Path, errors: list[ArtifactRecord]
) -> Mapping[str, object] | None:
    profile = null_fill_profile(path)
    resolved = path.resolve()
    if profile is None:
        errors.append(browser_parse_error_record(context, resolved, reason="파일을 읽을 수 없음"))
        return None
    if profile["null_filled"]:
        errors.append(
            browser_acquisition_anomaly_record(
                context,
                resolved,
                anomaly="null-filled-file",
                reason=f"{path.name} 파일이 NULL 바이트로 채워져 있음(취득 이상 의심)",
                fields={key: value for key, value in profile.items() if key != "data"},
            )
        )
        return None
    data = profile.get("data") or b""
    try:
        payload = evidence_json(bytes(data).decode("utf-8-sig"))
    except JSON_READ_ERRORS as exc:
        errors.append(browser_parse_error_record(context, resolved, reason="JSON 파싱 실패", error=exc))
        return None
    return payload if isinstance(payload, Mapping) else None
