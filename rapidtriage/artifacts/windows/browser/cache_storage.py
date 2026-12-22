"""Chromium cache and web storage rows."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from ....core.link_safe_walk import RootLinkGuard
from ....core.models import ArtifactRecord
from ...ai_agent_records import clean as redact_secret_text
from ..browser_cache import (
    CACHE_PARSER,
    CACHE_PARSER_VERSION,
    CacheBudget,
    chromium_cache_directories,
    decode_cache_directory,
)
from ..browser_webstorage import (
    MAX_WEB_STORAGE_VALUE_CHARS,
    WEB_STORAGE_PARSER,
    WEB_STORAGE_PARSER_VERSION,
    WebStorageBudget,
    WebStorageResult,
    decode_web_storage_directory,
    web_storage_directories,
)
from ..common import isoformat_from_timestamp
from .constants import BROWSER_PRIVACY_WARNING
from .form_values import browser_pii_value
from .row_records import (
    BrowserRowContext,
    browser_parse_error_record,
    browser_row_record,
)
from .urls import normalize_host, safe_parse_url


def collect_chromium_cache_rows(
    context: BrowserRowContext, profile_dir: Path, budget: CacheBudget, *, extra_roots: tuple[Path, ...] = ()
) -> Iterable[ArtifactRecord]:
    """``browser-cache-entry`` rows of a profile's HTTP / CacheStorage caches (bodies never kept).

    A corrupt entry is isolated: the directory keeps decoding and one ``browser-parse-error``
    row per directory carries the error count and up to 20 samples.
    """
    for directory, layout in chromium_cache_directories(profile_dir, extra_roots):
        try:
            result = decode_cache_directory(directory, layout, budget)
        except Exception as exc:  # one cache directory must never stop the provider
            yield browser_parse_error_record(context, directory, reason=f"{layout}-directory-failed", error=exc)
            continue
        for entry in result.entries:
            yield cache_entry_record(context, entry, directory)
        if result.error_count or "entry-cap-reached" in result.notes:
            record = browser_parse_error_record(
                context,
                directory,
                reason="cache-entries-corrupt" if result.error_count else "cache-entry-cap-reached",
            )
            record.details.update(
                {
                    "parser": CACHE_PARSER,
                    "parser_version": CACHE_PARSER_VERSION,
                    "cache_format": result.cache_format,
                    "corrupt_entry_count": result.error_count,
                    "decoded_entry_count": len(result.entries),
                    "error_samples": result.error_samples,
                    "notes": result.notes,
                    "entry_cap": budget.cap,
                }
            )
            yield record


def cache_entry_record(context: BrowserRowContext, entry: Mapping[str, object], directory: Path) -> ArtifactRecord:
    url = str(entry.get("url") or "")
    response_time = entry.get("response_time")
    timestamp = response_time or entry.get("created_at") or entry.get("last_used_at") or entry.get("entry_time")
    if response_time:
        kind = "cache-response"
    elif entry.get("created_at"):
        kind = "cache-created"
    else:
        kind = "cache-last-used" if entry.get("last_used_at") else "cache-stored"
    source_path = Path(str(entry.get("entry_file") or directory))
    fields = dict(entry)
    fields.pop("entry_file", None)
    fields.update(
        {
            "parser": CACHE_PARSER,
            "parser_version": CACHE_PARSER_VERSION,
            "recovery_method": entry.get("recovery_method") or "parsed",
            "host": normalize_host(safe_parse_url(url).netloc),
            "cache_dir": str(directory),
        }
    )
    return browser_row_record(
        context,
        "browser-cache-entry",
        source_path,
        timestamp=str(timestamp) if timestamp else None,
        timestamp_kind=kind,
        fields=fields,
        source_table=str(entry.get("cache_format") or ""),
        source_row_id=entry.get("cache_address") or entry.get("entry_hash"),
    )


def collect_chromium_web_storage_rows(
    context: BrowserRowContext, profile_dir: Path, budget: WebStorageBudget, *, guard: RootLinkGuard | None = None
) -> Iterable[ArtifactRecord]:
    """``browser-web-storage-entry`` / ``browser-web-storage-origin`` rows of a profile.

    Local Storage, Session Storage and IndexedDB hold what a web application
    kept on the machine (login tokens, user ids, cached web mail / messenger
    bodies, drafts). Values stay candidates: the row carries the origin, the
    key, the value length/SHA-256 and a bounded preview, plus the file offset
    the viewer needs for the full value. A store that cannot be read is
    isolated as one ``browser-parse-error`` row and the profile keeps going.
    """

    guard = guard or RootLinkGuard(profile_dir)
    for store_kind, directory in web_storage_directories(profile_dir, guard=guard):
        try:
            result = decode_web_storage_directory(directory, store_kind, budget, guard=guard)
        except Exception as exc:  # one store must never stop the provider
            yield browser_parse_error_record(context, directory, reason=f"{store_kind}-store-failed", error=exc)
            continue
        modified_at = web_storage_modified_at(directory, guard)
        for entry in result.entries:
            mtime = result.file_mtimes.get(str(entry["source_file"]))
            entry_modified_at = isoformat_from_timestamp(mtime) if mtime is not None else ""
            yield web_storage_entry_record(context, entry, directory, entry_modified_at)
        for summary in result.origins:
            yield web_storage_origin_record(context, summary, result, directory, modified_at)
        if result.error_count or result.files_truncated or "entry-cap-reached" in result.notes:
            record = browser_parse_error_record(
                context,
                directory,
                reason="web-storage-entry-cap-reached"
                if "entry-cap-reached" in result.notes
                else ("web-storage-files-truncated" if result.files_truncated and not result.error_count else "web-storage-files-unreadable"),
            )
            record.details.update(
                {
                    "parser": WEB_STORAGE_PARSER,
                    "parser_version": WEB_STORAGE_PARSER_VERSION,
                    "store_kind": store_kind,
                    "store_path": str(directory),
                    "corrupt_file_count": result.error_count,
                    "decoded_entry_count": len(result.entries),
                    "error_samples": result.error_samples,
                    "notes": result.notes,
                    "entry_cap": budget.cap,
                    "files_read": result.files_read,
                    "files_truncated": result.files_truncated,
                }
            )
            yield record


def web_storage_modified_at(directory: Path, guard: RootLinkGuard) -> str:
    """Newest mtime of the store's files — the only time web storage itself carries."""

    if not guard.allows(directory):
        return ""
    newest = 0.0
    try:
        for item in directory.iterdir():
            if not guard.allows(item) or not item.is_file():
                continue
            try:
                newest = max(newest, item.stat().st_mtime)
            except OSError:
                continue
    except OSError:
        return ""
    return isoformat_from_timestamp(newest) if newest else ""


def web_storage_value_fields(entry: Mapping[str, object]) -> dict[str, object]:
    """Preview policy of one web-storage value.

    Two existing mechanisms, in this order: ``browser_pii_value`` masks the
    whole value when the *key* names a secret or personal field (or the value
    itself looks like a phone/card/account number) and keeps only the SHA-256
    and the length; otherwise the preview goes through the AI-transcript
    redaction (``ai_agent_records.clean``), which replaces bearer tokens, JWTs,
    API keys, private keys and ``Authorization``/``Cookie`` headers found inside
    the kept text. Length and SHA-256 always describe the *whole* value.
    """

    text = str(entry.get("value_text") or "")
    key_name = str(entry.get("storage_key") or "")
    fields = browser_pii_value(key_name, text, preview_chars=MAX_WEB_STORAGE_VALUE_CHARS)
    fields["value_length"] = int(entry.get("value_length") or 0)
    fields["value_sha256"] = str(entry.get("value_sha256") or "")
    fields["value_truncated"] = bool(fields["value_truncated"] or entry.get("value_text_truncated"))
    fields["value_redacted"] = False
    if not fields["value_masked"] and text:
        redacted = redact_secret_text(text)
        if redacted != text:
            fields["value_preview"] = redacted
            fields["value_redacted"] = True
            fields["mask_reason"] = "secret-pattern-redacted"
    return fields


def web_storage_entry_record(
    context: BrowserRowContext, entry: Mapping[str, object], directory: Path, modified_at: str
) -> ArtifactRecord:
    fields = {
        key: value for key, value in entry.items()
        if key not in {"value_text", "source_value_hex", "source_value_hex_truncated"}
    }
    origin = str(entry.get("origin") or "")
    fields.update(
        {
            "parser": WEB_STORAGE_PARSER,
            "parser_version": WEB_STORAGE_PARSER_VERSION,
            "store_path": str(directory),
            "host": normalize_host(safe_parse_url(origin).netloc) if origin else "",
            "source_file_modified_at": modified_at,
            "validation_status": "key-value-candidate",
            "values_are_candidates": True,
            **web_storage_value_fields(entry),
        }
    )
    if "source_value_hex" in entry and not fields["value_masked"] and not fields["value_redacted"]:
        fields["source_value_hex"] = entry["source_value_hex"]
        fields["source_value_hex_truncated"] = entry["source_value_hex_truncated"]
    return browser_row_record(
        context,
        "browser-web-storage-entry",
        Path(str(entry.get("source_file") or directory)),
        timestamp=modified_at or None,
        timestamp_kind="source-file-modified",
        fields=fields,
        source_table=str(entry.get("store_kind") or ""),
        source_row_id=entry.get("leveldb_sequence"),
    )


def web_storage_origin_record(
    context: BrowserRowContext,
    summary: Mapping[str, object],
    result: WebStorageResult,
    directory: Path,
    modified_at: str,
) -> ArtifactRecord:
    origin = str(summary.get("origin") or "")
    fields = dict(summary)
    fields.update(
        {
            "parser": WEB_STORAGE_PARSER,
            "parser_version": WEB_STORAGE_PARSER_VERSION,
            "host": normalize_host(safe_parse_url(origin).netloc) if origin else "",
            "source_file_modified_at": modified_at,
            "files_read": result.files_read,
            "files_truncated": result.files_truncated,
            "entries_truncated": "entry-cap-reached" in result.notes,
            "notes": list(result.notes),
            "validation_status": "origin-summary-candidate",
            "values_are_candidates": True,
            "privacy_legal_warning": BROWSER_PRIVACY_WARNING,
        }
    )
    return browser_row_record(
        context,
        "browser-web-storage-origin",
        directory,
        timestamp=modified_at or None,
        timestamp_kind="source-file-modified",
        fields=fields,
        source_table=str(summary.get("store_kind") or ""),
        source_row_id=origin,
    )
