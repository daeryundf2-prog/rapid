from __future__ import annotations

import datetime as dt
import email
import hashlib
import json
import os
import platform
import posixpath
import re
import struct
import zipfile
import zlib
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from email import policy
from email.message import EmailMessage
from itertools import accumulate
from pathlib import Path
from typing import NamedTuple, Protocol
from xml.etree import ElementTree as ET

from ..artifacts import all_providers, collect_cached
from ..artifacts.windows.antiforensics import (
    RECOVERY_PASSWORD,
    RECOVERY_PASSWORD_LOOSE,
    is_recovery_key_text_name,
    redact_recovery_key_text,
    redact_recovery_passwords,
)
from ..artifacts.windows.system_extras import (
    FILEZILLA_PASS_ELEMENT,
    PPK_PRIVATE_LINES,
    PRIVATE_KEY_BLOCK,
    WITHHELD_TEXT,
    is_secret_store_path,
    redact_secret_store_text,
)
from . import collection_index
from .artifacts import UNREADABLE_PARTIAL_STATUS, checked_artifact_row
from .collection_scope import scopes as collection_scopes
from .collector_errors import collector_error_entry
from .doc_text import (
    OLE_SIGNATURE,
    DocumentText,
    TextTooLarge,
    decode_text_bytes,
    extract_doc_text,
    extract_hwp_text,
    extract_hwpx_text,
    extract_pdf_document_text,
    extract_ppt_text,
    extract_xls_text,
    read_document_bytes,
)
from .doc_text import (
    finalize as finalize_document_text,
)
from .files import file_time_origin_for_input_kind, is_tool_output_dir
from .input_root import InputRoot, resolve_input_root
from .json_safe import json_default
from .link_safe_walk import RootLinkGuard
from .models import DocumentCandidate, DocumentMatch
from .provider_progress import PROVIDER_SCAN_REPORT_EVERY
from .rules import RuleSet, annotate_docs_payload
from .safe_xml import safe_xml_fromstring
from .textnorm import locate_normalized, normalize_nfc, normalize_search_text

SUPPORTED_DOC_EXTS = {
    ".cell",
    ".cfg",
    ".conf",
    ".csv",
    ".doc",
    ".docx",
    ".hwp",
    ".hwpx",
    ".show",
    ".xls",
    ".ppt",
    ".eml",
    ".htm",
    ".html",
    ".ini",
    ".json",
    ".jsonl",
    ".log",
    ".md",
    ".mbox",
    ".msg",
    ".odp",
    ".ods",
    ".odt",
    ".pdf",
    ".pptx",
    ".pst",
    ".rtf",
    ".ost",
    ".tsv",
    ".txt",
    ".xlsx",
    ".xml",
    ".yaml",
    ".yml",
}
TEXT_EXTS = {
    "cfg",
    "conf",
    "csv",
    "ini",
    "json",
    "jsonl",
    "log",
    "md",
    "tsv",
    "txt",
    "xml",
    "yaml",
    "yml",
}
HTML_EXTS = {"htm", "html"}
OFFICE_OPEN_XML_EXTS = {"docx", "pptx", "xlsx"}
OFFICE_SEARCH_TEXT_VERSION = "shared-values-and-revision-fields-v1"
OFFICE_SEARCH_TEXT_KINDS = ("cell", "docx", "xlsx")
# Hancom Office 2014+ .cell/.show are OOXML containers (older ones are OLE).
HANCOM_OOXML_KINDS = {"cell": "xlsx", "show": "pptx"}
NATIVE_BINARY_EXTRACTORS = {
    "hwp": extract_hwp_text,
    "hwpx": extract_hwpx_text,
    "doc": extract_doc_text,
    "xls": extract_xls_text,
    "ppt": extract_ppt_text,
}
OPEN_DOCUMENT_EXTS = {"odp", "ods", "odt"}
DOCS_INDEX_TOKEN_PATTERN = re.compile(r"[\w@./:-]{2,}", flags=re.UNICODE)
# v2: index terms are NFC + casefold (v1 used str.lower(), so NFD text indexed
# as decomposed jamo). v1 indexes still load; queries are normalized either way.
DOCS_INDEX_VERSION = 2
MAX_EXTRACT_TEXT_BYTES = 50_000_000
MAX_ZIP_TEXT_MEMBER_BYTES = 10_000_000
MAX_ZIP_TEXT_TOTAL_BYTES = 50_000_000
MAX_ZIP_TEXT_MEMBER_COUNT = 2_000
MAX_PDF_STREAM_DECOMPRESSED_BYTES = 10_000_000


# One exception type for docs.py and the native extractors (doc_text).
TextExtractionTooLarge = TextTooLarge
BOUNDED_MAIL_CONTAINER_SCAN_LIMIT = 2 * 1024 * 1024
MANIFEST_COLLECT_MAX_WORKERS = 8


class ManifestProgress(Protocol):
    """Per-provider progress sink used by ``build_manifest`` (see core/run/progress.py)."""

    def provider_running(self, kind: str) -> None: ...

    def provider_finished(self, kind: str, *, status: str, artifact_count: int, **extra: object) -> None: ...


DocsProgress = Callable[[int, str], None]
"""``(documents extracted so far, Korean phase message)`` of a docs search (run progress)."""


def scan_document_candidates(
    root: InputRoot | Path, limit: int = 0, *, on_progress: DocsProgress | None = None
) -> list[DocumentCandidate]:
    input_root = resolve_input_root(root)
    origin = file_time_origin_for_input_kind(input_root.kind)
    candidates: list[DocumentCandidate] = []
    seen = 0
    guard = RootLinkGuard(input_root.root_path)
    index = collection_index.index_for(input_root.root_path)
    for dirpath, dirnames, files in collection_index.document_walk(input_root.root_path):
        dirnames[:] = [name for name in dirnames if not is_tool_output_dir(Path(dirpath) / name)]
        for name in files:
            seen += 1
            if on_progress is not None and seen % PROVIDER_SCAN_REPORT_EVERY == 0:
                on_progress(0, f"문서 후보 찾는 중 · 파일 {seen:,}개 확인 · 후보 {len(candidates):,}개")
            path = Path(dirpath) / name
            suffix = path.suffix.lower()
            if suffix not in SUPPORTED_DOC_EXTS:
                continue
            change_reason = ""
            try:
                if not guard.allows(path):
                    entry = index.entry_for(str(path.absolute())) if index is not None else None
                    if entry is None or not entry.visible:
                        continue
                    # An admitted file or its parent now points outside the root.
                    raise collection_index.ChangedDuringCollectionError(path)
                stat = path.stat()
                if index is not None:
                    stat = collection_index.validate_content(path) or stat
            except collection_index.ChangedDuringCollectionError as exc:
                collection_index.note_changed(path)
                key = index.key(str(path.absolute()))
                record = index.content.get(key) or index.entry_for(key)
                if record is None or record.info is None:
                    continue
                stat = record.info
                change_reason = str(exc)
            except OSError:
                continue
            candidates.append(
                DocumentCandidate(
                    path=str(path),
                    kind=suffix.lstrip("."),
                    size=stat.st_size,
                    modified_at=dt.datetime.fromtimestamp(stat.st_mtime, tz=dt.timezone.utc).isoformat(),
                    modified_at_origin=origin,
                    text_status="error" if change_reason else "",
                    text_reason=change_reason,
                )
            )
            if limit and len(candidates) >= limit:
                return candidates
    return candidates


def manifest_collect_workers(task_count: int) -> int:
    """Bounded worker count shared by the manifest and artifact stages.

    Provider collection is dominated by evidence-tree walks and file reads
    (I/O bound), so the cap is ``min(8, cpu_count)`` rather than the CPU count.
    """
    limit = min(MANIFEST_COLLECT_MAX_WORKERS, os.cpu_count() or 4)
    return max(1, min(limit, int(task_count)))


def provider_progress_key(provider: object) -> str:
    """Provider identity used by run progress (the collector kind)."""
    kind = str(getattr(provider, "collector_kind", "") or "").strip().lower()
    return kind or str(getattr(provider, "name", "") or "")


def manifest_summary_row(
    provider: object,
    payload: Mapping[str, object],
    *,
    output_path: Path | None = None,
) -> dict[str, object]:
    """Manifest provider row that references a per-kind artifacts output.

    Carries counts and the ``records_path`` of the JSONL row stream instead
    of an ``artifacts`` array (run-pipeline-mitigations I13).
    """
    from .artifact_profiles import payload_record_count, resolve_records_path

    summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
    records_path = resolve_records_path(payload, output_path)
    row: dict[str, object] = {
        "name": provider.name,
        "description": provider.description,
        "target_platform": provider.target_platform,
        "supported": provider.supported(),
        "artifact_count": payload_record_count(payload),
        "artifact_type_counts": dict(summary.get("artifact_type_counts") or {}),
        "records_path": str(records_path) if records_path is not None else None,
        "artifacts_output": str(output_path) if output_path is not None else None,
    }
    status = str(summary.get("collection_status") or "")
    if status and status != "completed":
        row["collection_status"] = status
    parser_errors = payload.get("parser_errors")
    if isinstance(parser_errors, list) and parser_errors:
        row["parser_errors"] = list(parser_errors)
    return row


def build_manifest(
    root: InputRoot | Path,
    keywords: Sequence[str],
    *,
    input_kind: str | None = None,
    progress: ManifestProgress | None = None,
    artifact_payloads: Mapping[str, Mapping[str, object]] | None = None,
    artifact_outputs: Mapping[str, Path] | None = None,
    records_dir: Path | None = None,
    media_hash_profile: str | None = None,
) -> dict[str, object]:
    """Assemble provider rows, collecting providers in parallel.

    Rows keep ``all_providers()`` order. Standalone (no ``records_dir``),
    each row embeds its ``artifacts`` array; providers already collected in
    this process (``collect_cached``) are cache hits. In a run,
    ``artifact_payloads``/``artifact_outputs`` (the artifacts stage results)
    and ``records_dir`` make every row a summary that points at the per-kind
    JSONL row stream: covered kinds reuse the artifacts-stage output and
    uncovered providers are collected into ``records_dir``. A provider whose
    collect raises is isolated (``collection_status: failed-isolated``)
    instead of aborting the whole manifest.
    """
    input_root = resolve_input_root(root, kind=input_kind)
    root_path = input_root.root_path
    providers = list(all_providers())
    covered = dict(artifact_payloads or {})
    outputs = dict(artifact_outputs or {})

    # Run plan hooks (core/run/progress.RunProgress): skipped/cancelled
    # manifest-group tasks are not collected; running ones can be cancelled.
    should_run = getattr(progress, "task_should_run", None)
    task_status = getattr(progress, "task_status", None)
    cancel_checker = getattr(progress, "cancel_checker", None)
    rows_reporter = getattr(progress, "rows_reporter", None)
    message_reporter = getattr(progress, "message_reporter", None)

    def collect_summary_row(provider: object, progress_key: str) -> dict[str, object]:
        from .artifacts import run_artifact_collection

        assert records_dir is not None
        # Providers outside the run profile are not run outputs
        # (artifacts_<kind>); keep them apart from the per-kind outputs.
        output_path = records_dir / MANIFEST_ONLY_RECORDS_DIR / f"rapidtriage-artifacts-{progress_key}.json"
        payload = run_artifact_collection(
            input_root,
            kind=progress_key,
            collector_options={"media_hash_profile": media_hash_profile} if progress_key == "media-image" else None,
            records_path=output_path.with_suffix(".jsonl"),
            use_cache=False,
            check_cancel=cancel_checker(progress_key) if callable(cancel_checker) else None,
            on_rows=rows_reporter(progress_key) if callable(rows_reporter) else None,
            on_message=message_reporter(progress_key) if callable(message_reporter) else None,
        )
        write_result(payload, output_path)
        row = manifest_summary_row(provider, payload, output_path=output_path)
        summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
        if summary.get("provider_stop_timeout"):
            row["provider_thread_left_running"] = str(summary.get("provider_thread") or "")
        return row

    def collect_row(provider: object) -> dict[str, object]:
        progress_key = provider_progress_key(provider)
        if progress_key in covered:
            return manifest_summary_row(provider, covered[progress_key], output_path=outputs.get(progress_key))
        if records_dir is not None and callable(should_run) and not should_run(progress_key):
            status = str(task_status(progress_key) or "skipped") if callable(task_status) else "skipped"
            return planned_out_manifest_row(provider, status)
        if progress is not None:
            progress.provider_running(progress_key)
        if records_dir is not None:
            row = collect_summary_row(provider, progress_key)
            if progress is not None:
                collection_status = str(row.get("collection_status") or "")
                status = {
                    "failed-isolated": "error",
                    "cancelled-partial": "partial",
                    UNREADABLE_PARTIAL_STATUS: "partial",
                }.get(collection_status, "completed")
                if status == "partial" and collection_status != UNREADABLE_PARTIAL_STATUS:
                    if not int(row.get("artifact_count") or 0):
                        status = "cancelled"
                stuck_thread = row.pop("provider_thread_left_running", None)
                progress.provider_finished(
                    progress_key,
                    status=status,
                    artifact_count=int(row.get("artifact_count") or 0),
                    # Only a RunProgress gets here with a stuck thread (cancel checker).
                    **({"stuck_thread": stuck_thread} if stuck_thread else {}),
                )
            return row
        row: dict[str, object] = {
            "name": provider.name,
            "description": provider.description,
            "target_platform": provider.target_platform,
            "supported": provider.supported(),
        }
        try:
            if progress_key == "media-image" and media_hash_profile is not None:
                provider = provider.with_options(media_hash_profile=media_hash_profile)
            indexed = collection_index.index_for(root_path) is not None
            row["artifacts"] = [
                checked_artifact_row(item.to_dict(), indexed=indexed)
                for item in collect_cached(provider, root_path)
            ]
        except Exception as exc:
            row["artifacts"] = []
            row["collection_status"] = "failed-isolated"
            row["parser_errors"] = [
                collector_error_entry(exc, kind=progress_key, collector_name=str(provider.name))
            ]
            if progress is not None:
                progress.provider_finished(progress_key, status="error", artifact_count=0)
            return row
        if progress is not None:
            progress.provider_finished(progress_key, status="completed", artifact_count=len(row["artifacts"]))
        return row

    with ThreadPoolExecutor(
        max_workers=manifest_collect_workers(len(providers)),
        thread_name_prefix="rapidtriage-manifest",
        initializer=collection_scopes.set, initargs=(collection_scopes.get(),),
    ) as executor:
        # executor.map yields in submission order, keeping the manifest
        # provider order deterministic regardless of completion order.
        provider_rows = list(executor.map(collect_row, providers))
    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "root": str(input_root.root_path),
        "platform": platform.platform(),
        "keywords": list(keywords),
        "providers": provider_rows,
    }


def planned_out_manifest_row(provider: object, status: str) -> dict[str, object]:
    """Manifest row of a provider the run plan skipped or cancelled before it started (no rows)."""
    return {
        "name": provider.name,
        "description": provider.description,
        "target_platform": provider.target_platform,
        "supported": provider.supported(),
        "artifact_count": 0,
        "artifact_type_counts": {},
        "records_path": None,
        "artifacts_output": None,
        "collection_status": status if status in {"skipped", "cancelled"} else "skipped",
        "plan_status": status,
    }


# Subdirectory of artifacts/ holding rows of providers the run profile
# does not schedule (collected only for the manifest).
MANIFEST_ONLY_RECORDS_DIR = "manifest-only"

MANIFEST_SUMMARY_PROVIDER_FIELDS = ("name", "description", "target_platform", "supported")


def build_manifest_summary(manifest_payload: Mapping[str, object]) -> dict[str, object]:
    """Reduce a manifest to per-provider counts for embedding in docs.json.

    The full artifact rows stay in ``rapidtriage-manifest.json`` and
    ``artifacts/rapidtriage-artifacts-<kind>.json``; docs.json keeps only
    ``{name, description, target_platform, supported, artifact_count}`` per
    provider so the same artifact arrays are never stored twice.
    """
    providers: list[dict[str, object]] = []
    for provider in manifest_payload.get("providers") or []:
        if not isinstance(provider, Mapping):
            continue
        row = {field: provider.get(field) for field in MANIFEST_SUMMARY_PROVIDER_FIELDS}
        artifacts = provider.get("artifacts")
        if isinstance(artifacts, list):
            row["artifact_count"] = len(artifacts)
        else:
            row["artifact_count"] = int(provider.get("artifact_count") or 0)
        providers.append(row)
    summary = {
        key: manifest_payload[key]
        for key in ("generated_at", "root", "platform", "keywords")
        if key in manifest_payload
    }
    summary["providers"] = providers
    return summary


# Keyword hits that only occur inside Windows shell boilerplate: desktop.ini
# ``[.ShellClassInfo]`` sections and ``shell32.dll`` resource references
# match a "shell" mode keyword without any user content.
DOCS_NOISE_TOKENS: dict[str, tuple[str, ...]] = {
    "shell-class-info": (".shellclassinfo", "shellclassinfo", "shell32.dll", "shell32"),
}


def keyword_noise_hint(haystack: str, keywords: Sequence[str]) -> str:
    """Noise hint name when every matched keyword occurs only inside noise tokens."""
    if not keywords:
        return ""
    for hint, tokens in DOCS_NOISE_TOKENS.items():
        stripped = haystack
        for token in tokens:
            stripped = stripped.replace(token, " ")
        if stripped != haystack and not any(keyword in stripped for keyword in keywords):
            return hint
    return ""


def run_docs_search(
    root: InputRoot | Path,
    keywords: Sequence[str],
    limit: int = 0,
    *,
    input_kind: str | None = None,
    rule_set: RuleSet | None = None,
    index_output: Path | None = None,
    manifest: Mapping[str, object] | None = None,
    text_sink: Callable[[str, str, str], None] | None = None,
    on_progress: DocsProgress | None = None,
) -> dict[str, object]:
    """Search documents under ``root``; ``manifest`` reuses an already-built
    provider manifest (run pipeline) instead of collecting providers again.

    ``text_sink(path, text, extraction_error)`` receives every candidate's
    extracted text in candidate order (the run pipeline spools it for the
    persist step's case DB so documents are not extracted twice).
    ``on_progress(documents_done, message)`` reports the candidate walk, the
    text extraction and the index build (minutes each on a full volume)."""
    input_root = resolve_input_root(root, kind=input_kind)
    normalized = [normalize_search_text(item) for item in keywords]
    candidates = scan_document_candidates(input_root, limit=limit, on_progress=on_progress)
    matches: list[DocumentMatch] = []
    text_by_path: dict[str, str] = {}
    extraction_errors: list[dict[str, object]] = []
    status_counts: Counter[str] = Counter()
    method_counts: Counter[str] = Counter()
    for done, candidate in enumerate(candidates):
        if on_progress is not None:
            on_progress(done, f"문서 텍스트 추출 중 · {done:,}/{len(candidates):,}개")
        extraction_error = ""
        try:
            path = Path(candidate.path)
            if candidate.text_status == "error":
                raise collection_index.ChangedDuringCollectionError(path)
            result = extract_document_text(path, candidate.kind)
        except TextExtractionTooLarge as exc:
            result = DocumentText("", status="too-large", reason=f"{exc}")
            extraction_error = f"{type(exc).__name__}: {exc}"
            extraction_errors.append(
                document_extraction_error(candidate, "input-too-large", exc, recoverable=True)
            )
        except (OSError, UnicodeError, zipfile.BadZipFile, ET.ParseError, ValueError, struct.error, IndexError, KeyError) as exc:
            result = DocumentText("", status="error", reason=f"{type(exc).__name__}: {exc}")
            extraction_error = f"{type(exc).__name__}: {exc}"
            reason = ("changed-during-collection" if isinstance(exc, collection_index.ChangedDuringCollectionError)
                      else "text-extraction-failed")
            extraction_errors.append(document_extraction_error(candidate, reason, exc, recoverable=True))
        text = result.text
        candidate.text_status = result.status
        candidate.extraction_method = result.method
        candidate.text_length = len(text)
        candidate.encrypted = result.encrypted
        candidate.text_reason = result.reason
        status_counts[result.status] += 1
        if result.method:
            method_counts[result.method] += 1
        if result.status in {"encrypted", "binary-rejected", "unsupported"} and not extraction_error:
            # Not an exception, but the document was not (fully) indexed: say so.
            extraction_error = f"{result.status}: {result.reason}"
        text_by_path[candidate.path] = text
        if text_sink is not None:
            text_sink(candidate.path, text, extraction_error)
        haystack = normalize_search_text(text) if normalized else ""
        matched = [keyword for keyword in normalized if keyword in haystack]
        candidate.matched = bool(matched)
        candidate.matched_keywords = list(matched)
        if not matched:
            continue
        matches.append(
            DocumentMatch(
                path=candidate.path,
                kind=candidate.kind,
                matched_keywords=matched,
                preview=build_preview(text, matched[0]),
                size=candidate.size,
                noise_hint=keyword_noise_hint(haystack, matched),
            )
        )
    payload = {
        "command": "docs",
        "root": str(input_root.root_path),
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "summary": {
            "candidate_count": len(candidates),
            "match_count": len(matches),
            "supported_extensions": sorted(SUPPORTED_DOC_EXTS),
            "text_status_counts": dict(sorted(status_counts.items())),
            "extraction_method_counts": dict(sorted(method_counts.items())),
            "indexed_with_text_count": sum(1 for item in candidates if item.text_length > 0),
            "encrypted_count": sum(1 for item in candidates if item.encrypted),
            "zero_text_count": sum(1 for item in candidates if item.text_length == 0),
            "zero_text_reason_counts": dict(
                Counter(item.text_reason or item.text_status for item in candidates if item.text_length == 0).most_common(30)
            ),
            "ocr_available": False,
            "listing_contract": "candidates lists every document; matched=true rows are the keyword hits (results)",
            "size_caps": build_docs_size_cap_disclosure(candidates),
        },
        "manifest": build_manifest_summary(
            manifest if manifest is not None else build_manifest(input_root, normalized)
        ),
        "candidates": [item.to_dict() for item in candidates],
        "results": [item.to_dict() for item in matches],
    }
    if extraction_errors:
        payload["summary"]["extraction_error_count"] = len(extraction_errors)
        payload["summary"]["skipped_document_count"] = len(extraction_errors)
        payload["extraction_errors"] = extraction_errors
    if rule_set is not None:
        annotate_docs_payload(payload, rule_set, text_by_path=text_by_path)
    if index_output is not None:
        if on_progress is not None:
            on_progress(len(candidates), f"문서 검색 색인 만드는 중 · 문서 {len(candidates):,}개")
        index_payload = build_docs_index(input_root, candidates, text_by_path)
        # Machine-read inverted index: written compact (C JSON encoder);
        # the indented writer took minutes on large cases.
        write_result(index_payload, index_output, indent=None)
        payload["index"] = {
            "command": "docs-index",
            "path": str(index_output),
            "strategy": index_payload["strategy"],
            "version": index_payload["version"],
            "document_count": index_payload["summary"]["indexed_document_count"],
            "term_count": index_payload["summary"]["term_count"],
        }
    return payload


def build_docs_size_cap_disclosure(candidates: Sequence[DocumentCandidate]) -> dict[str, object]:
    """Text-extraction size caps and the documents they stopped (``too-large``)."""
    too_large = [item for item in candidates if item.text_status == "too-large"]
    binary = [item for item in candidates if item.text_status == "binary-rejected"]
    return {
        "max_input_bytes": MAX_EXTRACT_TEXT_BYTES,
        "max_archive_member_bytes": MAX_ZIP_TEXT_MEMBER_BYTES,
        "max_archive_total_bytes": MAX_ZIP_TEXT_TOTAL_BYTES,
        "max_pdf_stream_decompressed_bytes": MAX_PDF_STREAM_DECOMPRESSED_BYTES,
        "too_large_count": len(too_large),
        "too_large_samples": [
            {"path": item.path, "size": item.size, "reason": item.text_reason} for item in too_large[:20]
        ],
        "binary_rejected_count": len(binary),
        "truncated": bool(too_large),
        "note": (
            f"크기 상한 초과 문서 {len(too_large)}건은 본문을 추출·색인하지 않았습니다(파일 {MAX_EXTRACT_TEXT_BYTES // 1_000_000} MB, "
            f"압축 멤버 {MAX_ZIP_TEXT_MEMBER_BYTES // 1_000_000} MB 상한). 비인쇄 문자 비율 초과 {len(binary)}건도 색인하지 않았습니다."
        ),
    }


def document_extraction_error(
    candidate: DocumentCandidate,
    reason: str,
    exc: BaseException,
    *,
    recoverable: bool,
) -> dict[str, object]:
    return {
        "path": candidate.path,
        "kind": candidate.kind,
        "size": candidate.size,
        "reason": reason,
        "error_type": type(exc).__name__,
        "message": str(exc),
        "recoverable": recoverable,
        "effect": "document-skipped-search-continues",
    }


def build_docs_index(
    root: InputRoot | Path,
    candidates: Sequence[DocumentCandidate],
    text_by_path: dict[str, str],
) -> dict[str, object]:
    input_root = resolve_input_root(root)
    documents = []
    postings: dict[str, list[dict[str, int]]] = {}
    total_occurrences = 0
    for document_id, candidate in enumerate(candidates):
        text = text_by_path.get(candidate.path, "")
        token_counts = Counter(tokenize_index_terms(text))
        total_occurrences += sum(token_counts.values())
        documents.append(
            {
                "id": document_id,
                "path": candidate.path,
                "kind": candidate.kind,
                "size": candidate.size,
                "modified_at": candidate.modified_at,
                "text_sha256": hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest(),
                "text_length": len(text),
                "token_count": sum(token_counts.values()),
                "unique_token_count": len(token_counts),
            }
        )
        for term, count in sorted(token_counts.items()):
            postings.setdefault(term, []).append({"document_id": document_id, "count": count})

    return {
        "command": "docs-index",
        "version": DOCS_INDEX_VERSION,
        "root": str(input_root.root_path),
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "strategy": "processed-text-inverted-index",
        "analyzer": {
            "case_fold": True,
            "case_fold_method": "unicode-casefold",
            "unicode_normalization": "NFC",
            "token_pattern": DOCS_INDEX_TOKEN_PATTERN.pattern,
            "stores_full_text": False,
            "stores_text_hashes": True,
        },
        "summary": {
            "candidate_count": len(candidates),
            "indexed_document_count": sum(1 for item in documents if int(item["text_length"]) > 0),
            "term_count": len(postings),
            "token_occurrence_count": total_occurrences,
        },
        "documents": documents,
        "terms": postings,
    }


def tokenize_index_terms(text: str) -> list[str]:
    # Tokenize the NFC form (NFD combining marks are not ``\w`` and would split
    # words), then casefold each token; queries go through the same function.
    return [
        normalize_search_text(match.group(0))[:256]
        for match in DOCS_INDEX_TOKEN_PATTERN.finditer(normalize_nfc(text))
    ]


def normalize_index_query_terms(keywords: Sequence[str]) -> list[str]:
    terms: list[str] = []
    seen: set[str] = set()
    for keyword in keywords:
        raw = str(keyword).strip()
        if not raw:
            continue
        tokens = tokenize_index_terms(raw)
        if not tokens:
            tokens = [normalize_search_text(raw)[:256]]
        for token in tokens:
            if token in seen:
                continue
            seen.add(token)
            terms.append(token)
    return terms


def load_docs_index(path: Path) -> dict[str, object]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("docs-index payload must be a JSON object")
    if payload.get("command") != "docs-index":
        raise ValueError("input is not a docs-index payload")
    if payload.get("strategy") != "processed-text-inverted-index":
        raise ValueError("unsupported docs-index strategy")
    if not isinstance(payload.get("documents"), list) or not isinstance(payload.get("terms"), dict):
        raise ValueError("docs-index payload is missing documents or terms")
    return payload


def query_docs_index(index_path: Path, keywords: Sequence[str], *, limit: int = 500) -> dict[str, object]:
    resolved = index_path.expanduser().resolve()
    payload = load_docs_index(resolved)
    index_sha256 = hashlib.sha256(resolved.read_bytes()).hexdigest()
    result = search_docs_index_payload(payload, keywords, limit=limit)
    result["index_file"] = {
        "path": str(resolved),
        "sha256": index_sha256,
        "size": resolved.stat().st_size,
    }
    result["query_hash"] = hashlib.sha256(
        json.dumps(
            {
                "index_sha256": index_sha256,
                "terms": result["query"]["terms"],
                "limit": result["query"]["effective_limit"],
            },
            ensure_ascii=False,
            sort_keys=True,
        ).encode("utf-8", errors="ignore")
    ).hexdigest()
    return result


MAX_SUBSTRING_EXPANSIONS_PER_TERM = 20000


def expand_index_query_terms(
    query_terms: Sequence[str],
    terms: Mapping[str, object],
    *,
    max_expansions: int = MAX_SUBSTRING_EXPANSIONS_PER_TERM,
) -> tuple[dict[str, list[str]], bool]:
    """Indexed tokens containing each query term (the term itself first)."""
    expansions: dict[str, list[str]] = {}
    truncated = False
    vocabulary = list(terms) if isinstance(terms, Mapping) else []
    for term in query_terms:
        if not term:
            continue
        found = [term] if term in terms else []
        for indexed in vocabulary:
            if indexed != term and term in indexed:
                if len(found) >= max_expansions:
                    truncated = True
                    break
                found.append(indexed)
        expansions[term] = found
    return expansions, truncated


def search_docs_index_payload(
    index_payload: Mapping[str, object],
    keywords: Sequence[str],
    *,
    limit: int = 500,
) -> dict[str, object]:
    query_terms = normalize_index_query_terms(keywords)
    effective_limit = max(1, min(int(limit or 500), 5000))
    documents = {
        int(document["id"]): document
        for document in index_payload.get("documents", [])
        if isinstance(document, dict) and "id" in document
    }
    terms = index_payload.get("terms") if isinstance(index_payload.get("terms"), dict) else {}
    scored: dict[int, dict[str, object]] = {}
    # Parser-quality r2: the index stores whole tokens only ("근로계약서를"),
    # so a query term is also matched inside longer indexed tokens
    # (substring over the vocabulary; Korean particles/compounds).
    expansions, expansion_truncated = expand_index_query_terms(query_terms, terms)
    for term in query_terms:
        posting_rows: list[object] = []
        for indexed_term in expansions.get(term, [term]):
            rows = terms.get(indexed_term, []) if isinstance(terms, dict) else []
            if isinstance(rows, list):
                posting_rows.extend(rows)
        for posting in posting_rows:
            if not isinstance(posting, dict):
                continue
            document_id = int(posting.get("document_id", -1))
            if document_id not in documents:
                continue
            count = max(0, int(posting.get("count") or 0))
            row = scored.setdefault(
                document_id,
                {
                    "document_id": document_id,
                    "score": 0,
                    "matched_terms": [],
                },
            )
            row["score"] = int(row["score"]) + count
            matched = row["matched_terms"]
            existing = next((item for item in matched if item["term"] == term), None)
            if existing is None:
                matched.append({"term": term, "count": count})
            else:
                existing["count"] = int(existing["count"]) + count

    ranked = sorted(
        scored.values(),
        key=lambda item: (
            -int(item["score"]),
            str(documents[int(item["document_id"])].get("path", "")),
            int(item["document_id"]),
        ),
    )
    results = []
    for item in ranked[:effective_limit]:
        document = documents[int(item["document_id"])]
        result_core = {
            "document_id": int(item["document_id"]),
            "source_locator": f"docs-index://document/{int(item['document_id'])}",
            "path": document.get("path"),
            "kind": document.get("kind"),
            "size": document.get("size"),
            "modified_at": document.get("modified_at"),
            "text_sha256": document.get("text_sha256"),
            "text_length": document.get("text_length"),
            "token_count": document.get("token_count"),
            "unique_token_count": document.get("unique_token_count"),
            "score": int(item["score"]),
            "matched_terms": item["matched_terms"],
            "preview_available": False,
            "verification_hint": "Open the source document or run source-search/docs for hit context; docs-index stores no full extracted text.",
        }
        results.append(
            {
                **result_core,
                "result_hash": hashlib.sha256(
                    json.dumps(result_core, ensure_ascii=False, sort_keys=True).encode("utf-8", errors="ignore")
                ).hexdigest(),
            }
        )

    found_terms = {match["term"] for result in results for match in result["matched_terms"]}
    query_core = {
        "keywords": list(keywords),
        "terms": query_terms,
        "requested_limit": int(limit or 0),
        "effective_limit": effective_limit,
        "term_count": len(query_terms),
    }
    summary = {
        "document_count": len(documents),
        "term_count": len(terms) if isinstance(terms, dict) else 0,
        "query_term_count": len(query_terms),
        "matched_document_count": len(ranked),
        "returned_result_count": len(results),
        "truncated": len(ranked) > len(results),
        "missing_terms": [term for term in query_terms if term not in found_terms],
        "stores_full_text": False,
        "match_mode": "token+substring",
        "substring_expanded_terms": {term: len(expansions.get(term, [])) for term in query_terms},
        "substring_expansion_truncated": expansion_truncated,
        "recall_note": (
            "색인은 단어(토큰) 단위입니다: 질의어는 색인 토큰 안의 부분 문자열로도 찾습니다(예: '계약' → '근로계약서를'). "
            "토큰 경계를 넘는 구절은 찾지 못하며, 원문 확인은 문서 검색(docs/source-search)으로 하십시오."
            + (" 부분 일치 확장이 상한에 걸려 일부 토큰을 보지 않았습니다." if expansion_truncated else "")
        ),
    }
    output_core = {
        "command": "docs-index-search",
        "profile_version": "docs-index-query-v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "root": index_payload.get("root"),
        "index_strategy": index_payload.get("strategy"),
        "index_version": index_payload.get("version"),
        "query": query_core,
        "summary": summary,
        "results": results,
        "result_hashes": [item["result_hash"] for item in results],
        "commercial_claim_allowed": False,
        "commercial_blockers": [
            "source-viewer-hit-context-validation-required",
            "sqlite-fts-parity-diff-required",
            "million-row-runtime-evidence-required",
        ],
    }
    return {
        **output_core,
        "payload_hash": hashlib.sha256(
            json.dumps(output_core, ensure_ascii=False, sort_keys=True).encode("utf-8", errors="ignore")
        ).hexdigest(),
    }


def write_result(payload: dict[str, object], output: Path, *, indent: int | None = 2) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", buffering=4 * 1024 * 1024) as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=indent, default=json_default)
        handle.write("\n")


def extract_document_text(
    path: Path,
    kind: str,
    *,
    max_input_bytes: int = MAX_EXTRACT_TEXT_BYTES,
) -> DocumentText:
    """Text plus status (ok/encrypted/no-text/binary-rejected/unsupported).

    Native binary formats (HWP/HWPX/DOC/XLS/PPT, PDF) go through
    ``core.doc_text``; the other kinds wrap :func:`extract_text`. An OOXML
    file that is an OLE container is an encrypted Office document.
    """
    collection_index.validate_content(path)
    try:
        result = _extract_document_text(path, kind, max_input_bytes=max_input_bytes)
    finally:
        # A parse failure can also be the first symptom of a concurrent edit.
        collection_index.validate_content(path)
    redacted = redact_document_text(path, result.text)
    return result if redacted == result.text else replace(result, text=redacted)


def redact_document_text(path: Path, text: str) -> str:
    """``text`` read from ``path`` with its secrets masked, as every document text is before it is
    shown or stored: BitLocker recovery passwords by content (checksum-validated), whatever the
    file name, before the text reaches the docs output, the docs index, the case DB or the console;
    R5 L2: wallet/credential stores and private keys withheld, saved-password lines masked."""
    return redact_secret_store_text(path, redact_recovery_key_text(path.name, text))


def _extract_document_text(path: Path, kind: str, *, max_input_bytes: int) -> DocumentText:
    kind = kind.lower()
    if max_input_bytes > 0 and path.stat().st_size > max_input_bytes:
        raise TextExtractionTooLarge(f"{kind} file exceeds text extraction size limit")
    if kind in NATIVE_BINARY_EXTRACTORS:
        return NATIVE_BINARY_EXTRACTORS[kind](path)
    if kind == "pdf":
        return extract_pdf_document_text(path)
    if kind in OFFICE_OPEN_XML_EXTS or kind in HANCOM_OOXML_KINDS or kind in OPEN_DOCUMENT_EXTS:
        with collection_index.open_content(path) as handle:
            head = handle.read(8)
        if head == OLE_SIGNATURE:
            if kind in HANCOM_OOXML_KINDS:
                legacy = extract_xls_text if kind == "cell" else extract_ppt_text
                return legacy(path)
            return finalize_document_text("", method="ooxml", encrypted=True, empty_reason="암호화된 Office 문서(OLE EncryptionInfo 컨테이너)")
        if not head.startswith(b"PK"):
            return DocumentText("", status="unsupported", method="ooxml", reason="ZIP/OLE 헤더 없음")
        effective = HANCOM_OOXML_KINDS.get(kind, kind)
        text = extract_text(path, effective, max_input_bytes=max_input_bytes)
        return finalize_document_text(text, method=f"{effective}-xml")
    text = extract_text(path, kind, max_input_bytes=max_input_bytes)
    return finalize_document_text(text, method=f"{kind}-text")


def extract_text(
    path: Path,
    kind: str,
    *,
    max_input_bytes: int = MAX_EXTRACT_TEXT_BYTES,
    max_archive_member_bytes: int = MAX_ZIP_TEXT_MEMBER_BYTES,
    max_archive_total_bytes: int = MAX_ZIP_TEXT_TOTAL_BYTES,
    max_archive_member_count: int = MAX_ZIP_TEXT_MEMBER_COUNT,
    max_pdf_stream_decompressed_bytes: int = MAX_PDF_STREAM_DECOMPRESSED_BYTES,
) -> str:
    """Plain text of a document; checksum-valid BitLocker recovery passwords are masked
    whatever the file name (:func:`~rapidtriage.artifacts.windows.antiforensics.redact_recovery_key_text`)."""
    return extract_redacted_text(
        path,
        kind,
        max_input_bytes=max_input_bytes,
        max_archive_member_bytes=max_archive_member_bytes,
        max_archive_total_bytes=max_archive_total_bytes,
        max_archive_member_count=max_archive_member_count,
        max_pdf_stream_decompressed_bytes=max_pdf_stream_decompressed_bytes,
    )[0]


def extract_redacted_text(
    path: Path,
    kind: str,
    *,
    max_input_bytes: int = MAX_EXTRACT_TEXT_BYTES,
    max_archive_member_bytes: int = MAX_ZIP_TEXT_MEMBER_BYTES,
    max_archive_total_bytes: int = MAX_ZIP_TEXT_TOTAL_BYTES,
    max_archive_member_count: int = MAX_ZIP_TEXT_MEMBER_COUNT,
    max_pdf_stream_decompressed_bytes: int = MAX_PDF_STREAM_DECOMPRESSED_BYTES,
    include_layout: bool = False,
) -> tuple[str, bool]:
    """``(text, redacted)``: :func:`extract_text`, and whether masking changed it (the console says so)."""
    text, masked = _extract_text(
        path,
        kind,
        max_input_bytes=max_input_bytes,
        max_archive_member_bytes=max_archive_member_bytes,
        max_archive_total_bytes=max_archive_total_bytes,
        max_archive_member_count=max_archive_member_count,
        max_pdf_stream_decompressed_bytes=max_pdf_stream_decompressed_bytes,
        include_layout=include_layout,
    )
    redacted = redact_document_text(path, text)
    return redacted, masked or redacted != text


def _extract_text(
    path: Path,
    kind: str,
    *,
    max_input_bytes: int,
    max_archive_member_bytes: int,
    max_archive_total_bytes: int,
    max_archive_member_count: int,
    max_pdf_stream_decompressed_bytes: int,
    include_layout: bool,
) -> tuple[str, bool]:
    """``(text, masked)``: ``masked`` when the extractor already masked secrets its layout labels would split."""
    if max_input_bytes > 0 and path.stat().st_size > max_input_bytes:
        raise TextExtractionTooLarge(f"{kind} file exceeds text extraction size limit")
    if kind in NATIVE_BINARY_EXTRACTORS:
        return NATIVE_BINARY_EXTRACTORS[kind](path).text, False
    if kind in HANCOM_OOXML_KINDS:
        kind = HANCOM_OOXML_KINDS[kind]
    if kind in TEXT_EXTS:
        return decode_text_bytes(read_document_bytes(path)), False
    if kind == "eml":
        return _extract_eml_text(path), False
    if kind == "mbox":
        return _extract_mbox_text(path), False
    if kind in {"msg", "ost", "pst"}:
        return _extract_bounded_container_text(path), False
    if kind in HTML_EXTS:
        return _strip_markup(decode_text_bytes(read_document_bytes(path))), False
    if kind in OFFICE_OPEN_XML_EXTS:
        return _extract_office_open_xml_text(
            path,
            kind,
            max_member_bytes=max_archive_member_bytes,
            max_total_bytes=max_archive_total_bytes,
            max_member_count=max_archive_member_count,
            include_layout=include_layout,
        )
    if kind in OPEN_DOCUMENT_EXTS:
        text = _extract_open_document_text(
            path,
            max_member_bytes=max_archive_member_bytes,
            max_total_bytes=max_archive_total_bytes,
            max_member_count=max_archive_member_count,
        )
        return text, False
    if kind == "pdf":
        native = extract_pdf_document_text(path, max_stream_bytes=max_pdf_stream_decompressed_bytes)
        if native.status in {"ok", "encrypted", "no-text", "binary-rejected"}:
            return native.text, False
        return _extract_pdf_text(path, max_stream_decompressed_bytes=max_pdf_stream_decompressed_bytes), False
    if kind == "rtf":
        return _extract_rtf_text(path), False
    return "", False


def _check_zip_member_limits(
    archive: zipfile.ZipFile,
    names: list[str],
    *,
    max_member_bytes: int,
    max_total_bytes: int,
    max_member_count: int,
) -> None:
    if max_member_count > 0 and len(names) > max_member_count:
        raise TextExtractionTooLarge("archive contains too many text extraction members")
    total = 0
    for name in names:
        info = archive.getinfo(name)
        if max_member_bytes > 0 and info.file_size > max_member_bytes:
            raise TextExtractionTooLarge(f"archive member exceeds text extraction size limit: {name}")
        total += info.file_size
        if max_total_bytes > 0 and total > max_total_bytes:
            raise TextExtractionTooLarge("archive expands beyond text extraction size limit")


def _extract_office_open_xml_text(
    path: Path,
    kind: str,
    *,
    max_member_bytes: int = MAX_ZIP_TEXT_MEMBER_BYTES,
    max_total_bytes: int = MAX_ZIP_TEXT_TOTAL_BYTES,
    max_member_count: int = MAX_ZIP_TEXT_MEMBER_COUNT,
    include_layout: bool = False,
) -> tuple[str, bool]:
    """``(text, masked)``: the part texts (``include_layout``: with part, cell and revision labels);
    ``masked`` when secrets were already masked here because labels would split them."""
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        members = set(archive.namelist())
        if kind == "xlsx":
            sheets = _xlsx_sheet_parts(
                archive,
                members,
                max_member_bytes=max_member_bytes,
                max_total_bytes=max_total_bytes,
                max_member_count=max_member_count,
            )
        else:
            part_pattern = r"word/document\.xml" if kind == "docx" else r"ppt/slides/slide[^/]*\.xml"
            sheets = [(name, name) for name in sorted(members, key=_part_order) if re.fullmatch(part_pattern, name)]
        parts = [part for _, part in sheets]
        names = [*parts, *(name for name in XLSX_INDEX_PARTS if kind == "xlsx" and name in members)]
        has_shared = kind == "xlsx" and XLSX_SHARED_STRINGS in members
        if has_shared:
            names.append(XLSX_SHARED_STRINGS)
        _check_zip_member_limits(
            archive,
            names,
            max_member_bytes=max_member_bytes,
            max_total_bytes=max_total_bytes,
            max_member_count=max_member_count,
        )
        shared: list[tuple[str, ...]] = []
        phonetics: list[str] = []
        if has_shared:
            strings = safe_xml_fromstring(archive.read(XLSX_SHARED_STRINGS))
            shared = [_xlsx_nodes(item) for item in strings.findall("{*}si")]
            phonetics.extend(_xlsx_phonetics(strings))
        used_shared: set[int] = set()
        layout = _MaskLayout()
        remaining = max_total_bytes or MAX_EXTRACT_TEXT_BYTES
        display_budget = remaining
        for label, name in sheets:
            root = safe_xml_fromstring(archive.read(name))
            if kind == "docx":
                return _docx_text(path, root, include_layout=include_layout)
            if kind == "xlsx":
                heading = name if label == name else f"{label} ({name})"
                rows, sheet_budget = _xlsx_rows(
                    root, shared, used_shared, max_chars=remaining - len(heading) - 2,
                    include_layout=include_layout,
                )
                phonetics.extend(_xlsx_phonetics(root))
                cells = [cell for row in rows for cell in row]
                if any(not cell.repeated or cell.cached_formula for cell in cells) if not include_layout else cells:
                    remaining = sheet_budget
                if not include_layout:
                    display_budget -= sum(len("".join(cell.nodes)) + len(cell.address or "") + 3 for cell in cells)
                    if display_budget < 0:
                        # WHY: the preview order repeats every shared-string reference of the evidence, which the
                        # search text's byte budget does not bound; past that budget the search text is masked
                        # against its own, the cell-alone and the text-node-alone orders only.
                        layout.display = None
                layout.sheet(f"{heading}\n", rows)
            else:
                nodes: list[str] = []
                for paragraph in root.iterfind(".//{*}p"):
                    runs = [run.text for run in _office_runs(paragraph)]
                    if "".join(runs).strip():
                        nodes.extend(["\n", *runs] if nodes else runs)
                if nodes:
                    layout.section(f"{name.rsplit('/', 1)[-1]}\n")
                    layout.lines([nodes], ("\n", " "))
        # WHY: Unreferenced shared strings can retain evidence of earlier edits or text
        # from unreadable sheets, so keep them searchable after the sheet contents.
        unused = [nodes for index, nodes in enumerate(shared) if index not in used_shared and "".join(nodes).strip()]
        if unused:
            layout.section(f"{XLSX_SHARED_STRINGS} (셀이 참조하지 않는 공유 문자열)\n")
            layout.lines([_strip_nodes(nodes) for nodes in unused], ("\n", " "))
        if phonetics:
            layout.section("발음 주석 (셀 값 아님)\n")
            layout.lines([(text,) for text in phonetics], ("\n", " "))
        shown = layout.display if include_layout else layout.search
        other = layout.search if include_layout else layout.display
        orders = [order for order in (shown, other, layout.unit_order(), layout.node_order()) if order is not None]
        masked = _mask_units(path, layout.texts, orders)
        if masked is None:
            return WITHHELD_TEXT, True
        return _render_items(shown or [], masked[0], shown=include_layout), masked[1]


_Label = tuple[str, str]
"""Layout text ``(shown, plain)``: shown in the preview, read by the masking as ``plain``."""


class _Slice(NamedTuple):
    """``texts[unit][start:end]`` of the evidence units being masked."""

    unit: int
    start: int
    end: int


_MaskItem = _Slice | _Label
# WHY: two line breaks are more than the one separator the recovery-password format allows between
# digit groups, so each XML text node is redacted on its own; the whitespace-collapsed form of that
# order joins nodes with one space, as the pre-layout extraction did.
_NODE_SEPARATOR: _Label = ("\n\n", "\n\n")


class _MaskLayout:
    """Evidence units (cell values, slide bodies) with their XML text-node boundaries, in two reading orders:
    ``display`` (the preview, with labels) and ``search`` (the search text).

    A label reaches the masking as its ``plain`` text, which is the separator the search text uses,
    so the masking reads plain text while the preview keeps labels. ``display`` is ``None`` once it
    outgrew the extraction budget.
    """

    def __init__(self) -> None:
        self.texts: list[str] = []
        self.bounds: list[tuple[int, ...]] = []
        self.display: list[_MaskItem] | None = []
        self.search: list[_MaskItem] = []
        self.shared_units: dict[int, _Slice] = {}

    def _unit(self, nodes: Sequence[str]) -> _Slice:
        self.bounds.append(tuple(accumulate(len(node) for node in nodes)))
        self.texts.append("".join(nodes))
        return _Slice(len(self.texts) - 1, 0, len(self.texts[-1]))

    def _orders(self) -> list[list[_MaskItem]]:
        return [order for order in (self.display, self.search) if order is not None]

    @staticmethod
    def _open(order: list[_MaskItem], heading: str) -> None:
        if order:
            order.append(("\n\n", "\n\n"))
        order.append((heading, ""))

    def section(self, heading: str) -> None:
        for order in self._orders():
            self._open(order, heading)

    def lines(self, values: Sequence[Sequence[str]], separator: _Label) -> None:
        slices = [self._unit(nodes) for nodes in values]
        for order in self._orders():
            for position, piece in enumerate(slices):
                if position:
                    order.append(separator)
                order.append(piece)

    def sheet(self, heading: str, rows: Sequence[Sequence[_XlsxCell]]) -> None:
        """``A1: value`` cells, tab-separated per row, for the preview; the stripped values (cached formulas first,
        repeated shared strings left out) space-joined for the search text."""
        display = self.display
        cores: list[_Slice | None] = []
        for row in rows:
            for position, cell in enumerate(row):
                core = _strip_nodes(cell.nodes)
                piece = self.shared_units.get(cell.shared) if cell.shared is not None else None
                if piece is None and (display is not None or not cell.repeated):
                    piece = self._unit(core)
                    if cell.shared is not None:
                        # WHY: every reference to one shared string shows the same evidence unit, so a
                        # secret masked at one reference is masked at all of them.
                        self.shared_units[cell.shared] = piece
                cores.append(piece)
                if display is None or piece is None:
                    continue
                if len(cores) == 1:
                    self._open(display, heading)
                else:
                    display.append(("\t", " ") if position else ("\n", " "))
                if cell.address:
                    display.append((f"{cell.address}: ", ""))
                if cell.prefix:
                    display.append((cell.prefix, cell.prefix))
                value = "".join(cell.nodes)
                lead = value[: len(value) - len(value.lstrip())]
                if lead:
                    display.append((lead, ""))
                display.append(piece)
                if trail := value[len(lead) + piece.end :]:
                    display.append((trail, ""))
        entries: list[list[_MaskItem]] = []
        for cell, piece in zip((cell for row in rows for cell in row), cores, strict=True):
            if cell.cached_formula:
                entries.append([self._unit((cell.cached_formula,))])
            if not cell.repeated and piece is not None:
                entries.append([(cell.prefix, cell.prefix), piece] if cell.prefix else [piece])
        if entries:
            self._open(self.search, "")
            for position, entry in enumerate(entries):
                if position:
                    self.search.append((" ", " "))
                self.search.extend(entry)

    def node_order(self) -> list[_MaskItem]:
        """Every XML text node on its own (:data:`_NODE_SEPARATOR`)."""
        order: list[_MaskItem] = []
        for unit, bounds in enumerate(self.bounds):
            start = 0
            for end in bounds:
                if order:
                    order.append(_NODE_SEPARATOR)
                order.append(_Slice(unit, start, end))
                start = end
        return order

    def unit_order(self) -> list[_MaskItem]:
        """Every evidence unit (cell value, slide body) on its own (:data:`_NODE_SEPARATOR`)."""
        order: list[_MaskItem] = []
        for unit, text in enumerate(self.texts):
            if order:
                order.append(_NODE_SEPARATOR)
            order.append(_Slice(unit, 0, len(text)))
        return order


def _render_items(items: Sequence[_MaskItem], texts: Sequence[str], *, shown: bool) -> str:
    return "".join(texts[item.unit] if isinstance(item, _Slice) else item[0 if shown else 1] for item in items)


def _strip_nodes(nodes: Sequence[str]) -> tuple[str, ...]:
    """``nodes`` whose concatenation is ``"".join(nodes).strip()``."""
    first, last = 0, len(nodes)
    while first < last and not nodes[first].strip():
        first += 1
    while last > first and not nodes[last - 1].strip():
        last -= 1
    kept = list(nodes[first:last])
    if kept:
        kept[0] = kept[0].lstrip()
        kept[-1] = kept[-1].rstrip()
    return tuple(kept)


class _UnitSpan(NamedTuple):
    """A redactor substitution found in one reading order, in evidence-unit coordinates."""

    order: int
    pieces: tuple[_Slice, ...]
    at: tuple[int, int] | None
    replacement: str


def _mask_units(path: Path, texts: Sequence[str], orders: Sequence[Sequence[_MaskItem]]) -> tuple[list[str], bool] | None:
    """``texts`` with every character masked that the redactor substitutes in any reading order, and
    whether masking changed text; ``None`` when a substitution cannot be reproduced.

    Each order (and its whitespace-collapsed form) is redacted from the original texts, so a secret
    one order splits or glues to its neighbour is still masked where another order finds it. The
    substitutions that overlap form one masked region; it shows the replacements of the first order
    whose substitutions cover the whole region, else of the order covering most of it.
    """
    spans: list[_UnitSpan] = []
    for collapse in (False, True):
        for number, items in enumerate(orders):
            found = _order_spans(path, texts, items, number + (len(orders) if collapse else 0), collapse=collapse)
            if found is None:
                return None
            spans.extend(found)
    if not spans:
        return list(texts), False
    parent = list(range(len(spans)))

    def root(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    pieces = sorted((piece.unit, piece.start, piece.end, index) for index, span in enumerate(spans) for piece in span.pieces)
    unit, reach, owner = -1, -1, -1
    for piece_unit, start, end, index in pieces:
        if piece_unit == unit and start < reach:
            parent[root(index)] = root(owner)
            reach = max(reach, end)
        else:
            unit, reach, owner = piece_unit, end, index
    regions: dict[int, list[int]] = {}
    for index in range(len(spans)):
        regions.setdefault(root(index), []).append(index)
    cuts: dict[int, list[tuple[int, int]]] = {}
    inserts: dict[int, dict[tuple[int, str], int]] = {}
    for members in regions.values():
        size = _covered(piece for index in members for piece in spans[index].pieces)
        by_order: dict[int, list[_Slice]] = {}
        for index in members:
            by_order.setdefault(spans[index].order, []).extend(spans[index].pieces)
        # WHY: an order can read one evidence unit more than once (a shared string a sheet references
        # twice), so its coverage counts each character once.
        coverage = {order: _covered(pieces) for order, pieces in by_order.items()}
        chosen = min(coverage, key=lambda order: (coverage[order] != size, -coverage[order], order))
        for index in members:
            for piece in spans[index].pieces:
                cuts.setdefault(piece.unit, []).append((piece.start, piece.end))
            at = spans[index].at
            if spans[index].order == chosen and at is not None:
                inserts.setdefault(at[0], {}).setdefault((at[1], spans[index].replacement), index)
    masked = list(texts)
    for unit_index in cuts.keys() | inserts.keys():
        placed = [(offset, index, replacement) for (offset, replacement), index in inserts.get(unit_index, {}).items()]
        masked[unit_index] = _render_unit(texts[unit_index], cuts.get(unit_index, []), placed)
    return masked, True


def _covered(pieces: Iterator[_Slice] | Sequence[_Slice]) -> int:
    """Characters covered by ``pieces`` (overlaps counted once)."""
    total = 0
    unit, reach = -1, -1
    for piece in sorted(pieces):
        if piece.unit != unit:
            unit, reach = piece.unit, piece.start
        start = max(piece.start, reach)
        if piece.end > start:
            total += piece.end - start
            reach = piece.end
    return total


def _render_unit(text: str, cuts: list[tuple[int, int]], inserts: list[tuple[int, int, str]]) -> str:
    """``text`` without the ``cuts`` ranges, each replacement inserted at its offset (after a cut it falls inside)."""
    merged: list[list[int]] = []
    for start, end in sorted(cuts):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    pending = sorted(inserts)
    out: list[str] = []
    kept = 0
    next_insert = 0
    for start, end in [*merged, [len(text), len(text)]]:
        while next_insert < len(pending) and pending[next_insert][0] <= start:
            offset = max(pending[next_insert][0], kept)
            out.append(text[kept:offset])
            kept = offset
            out.append(pending[next_insert][2])
            next_insert += 1
        out.append(text[kept:start])
        kept = max(kept, end)
    return "".join(out)


def _order_spans(path: Path, texts: Sequence[str], items: Sequence[_MaskItem], number: int, *, collapse: bool) -> list[_UnitSpan] | None:
    """The redactor's substitutions in the text ``items`` read in order (``collapse``: whitespace-collapsed), mapped to units."""
    parts = [texts[item.unit][item.start : item.end] if isinstance(item, _Slice) else item[1] for item in items]
    plain = "".join(parts)
    ranges: list[tuple[int, int, str]] = []
    if not collapse:
        found = _redaction_spans(path, plain)
        if found is None:
            return None
        ranges = found
    else:
        canonical = " ".join(plain.split())
        if canonical == plain:
            return []
        found = _redaction_spans(path, canonical)
        if found is None:
            return None
        if found:
            # WHY: collapsing whitespace joins secret digit groups that layout whitespace keeps apart in the evidence text.
            blocks = _collapsed_blocks(plain, canonical)
            if blocks is None:
                return None
            ranges = [(blocks(start), blocks(end - 1) + 1 if end > start else blocks(start), text) for start, end, text in found]
    starts = list(accumulate((len(part) for part in parts), initial=0))
    spans: list[_UnitSpan] = []
    for start, end, replacement in ranges:
        pieces: list[_Slice] = []
        index = max(bisect_right(starts, start) - 1, 0)
        while index < len(items) and starts[index] < end:
            item = items[index]
            low, high = max(start, starts[index]), min(end, starts[index + 1])
            if isinstance(item, _Slice) and low < high:
                pieces.append(_Slice(item.unit, item.start + low - starts[index], item.start + high - starts[index]))
            index += 1
        at = (pieces[0].unit, pieces[0].start) if pieces else _nearest_unit_offset(items, starts, start)
        spans.append(_UnitSpan(number, tuple(pieces), at, replacement))
    return spans


def _collapsed_blocks(plain: str, canonical: str) -> Callable[[int], int] | None:
    """Map a ``canonical`` (whitespace-collapsed ``plain``) index to its ``plain`` index; a collapsed space maps to the run's first whitespace."""
    canonical_starts: list[int] = []
    plain_starts: list[int] = []
    length = 0
    previous_end = 0
    for match in re.finditer(r"\S+", plain):
        if canonical_starts:
            canonical_starts.append(length)
            plain_starts.append(previous_end)
            length += 1
        canonical_starts.append(length)
        plain_starts.append(match.start())
        length += match.end() - match.start()
        previous_end = match.end()
    if length != len(canonical):
        return None

    def locate(index: int) -> int:
        if index >= len(canonical):
            return len(plain)
        block = bisect_right(canonical_starts, index) - 1
        return plain_starts[block] + index - canonical_starts[block]

    return locate


def _nearest_unit_offset(items: Sequence[_MaskItem], starts: Sequence[int], position: int) -> tuple[int, int] | None:
    """Where a substitution covering no evidence character is shown: its position inside the evidence there,
    else the end of the evidence before it, else the start of the one after."""
    index = min(max(bisect_right(starts, position) - 1, 0), len(items) - 1) if items else -1
    if index >= 0 and isinstance(items[index], _Slice) and starts[index] <= position <= starts[index + 1]:
        return items[index].unit, items[index].start + position - starts[index]
    for back in range(index, -1, -1):
        item = items[back]
        if isinstance(item, _Slice):
            return item.unit, item.end
    for ahead in range(index + 1, len(items)):
        item = items[ahead]
        if isinstance(item, _Slice):
            return item.unit, item.start
    return None


class _Substitutions:
    """Text under sequential regex substitutions, keeping each substituted span's range in the original text."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.spans: list[tuple[int, int, int, int]] = []
        """``(start, end, original start, original end)`` of each substitution in :attr:`text`, in order."""
        self.lost = False
        """A match fell inside text an earlier substitution here had already extended over."""

    def apply(self, pattern: re.Pattern[str], replace: Callable[[str], str]) -> None:
        """``pattern.sub`` with ``replace`` called on each matched text, as the redactors' ``re.sub`` calls do."""
        pieces: list[str] = []
        spans: list[tuple[int, int, int, int]] = []
        old = 0
        shift = 0
        delta = 0
        copied = 0
        for match in pattern.finditer(self.text):
            start, end = match.span()
            matched = match.group(0)
            replacement = replace(matched)
            if replacement == matched:
                continue
            # WHY: a redactor that re-emits captured evidence at the edges of its match (FileZilla keeps the
            # ``<Pass …>`` and ``</Pass>`` tags) substitutes only the text between; the kept groups stay
            # evidence in their own runs and remain subject to every other reading order's masking.
            head = tail = 0
            if pattern.groups:
                first, last = match.group(1), match.group(pattern.groups)
                if first is not None and match.start(1) == start and replacement.startswith(first):
                    head = len(first)
                if (
                    pattern.groups > 1 and last is not None and match.end(pattern.groups) == end
                    and head + len(last) <= min(len(matched), len(replacement)) and replacement.endswith(last)
                ):
                    tail = len(last)
            start, end = start + head, end - tail
            replacement = replacement[head : len(replacement) - tail]
            if start < copied:
                self.lost = True
                continue
            while old < len(self.spans) and self.spans[old][1] <= start:
                span = self.spans[old]
                spans.append((span[0] + shift, span[1] + shift, span[2], span[3]))
                delta = span[3] - span[1]
                old += 1
            original_start = start + delta
            if old < len(self.spans) and self.spans[old][0] < start:
                # WHY: a match starting inside an earlier substitution covers that substitution's whole original evidence range.
                replacement = self.text[self.spans[old][0] : start] + replacement
                start, original_start = self.spans[old][0], self.spans[old][2]
            original_end = end + delta
            while old < len(self.spans) and self.spans[old][0] < end:
                span = self.spans[old]
                if span[1] > end:
                    replacement += self.text[end : span[1]]
                    end = span[1]
                original_end = end - span[1] + span[3]
                delta = span[3] - span[1]
                old += 1
            pieces.append(self.text[copied:start])
            spans.append((start + shift, start + shift + len(replacement), original_start, original_end))
            pieces.append(replacement)
            shift += len(replacement) - (end - start)
            copied = end
        if not pieces:
            return
        spans.extend((span[0] + shift, span[1] + shift, span[2], span[3]) for span in self.spans[old:])
        pieces.append(self.text[copied:])
        self.text = "".join(pieces)
        self.spans = spans


def _redaction_spans(path: Path, text: str) -> list[tuple[int, int, str]] | None:
    """``(start, end, replacement)`` spans of ``text`` that :func:`redact_document_text` substitutes, in order.

    The same patterns run in the same order, and each match is replaced by the redactor itself, so
    neighbouring secrets keep separate ranges. The WinSCP ``.ini``/``.reg`` line passes are not
    replayed (they apply only to those file names). ``None`` when the replayed text differs from
    the redactor's output.
    """
    expected = redact_document_text(path, text)
    if expected == text:
        return []
    replay = _Substitutions(text)
    replay.apply(RECOVERY_PASSWORD_LOOSE, redact_recovery_passwords)
    if replay.text and is_recovery_key_text_name(path.name):
        replay.apply(RECOVERY_PASSWORD, lambda value: redact_recovery_key_text(path.name, value))
    if replay.text and is_secret_store_path(path):
        replay.apply(re.compile(r".+", re.DOTALL), lambda _value: WITHHELD_TEXT)
    elif replay.text:
        for pattern in (FILEZILLA_PASS_ELEMENT, PRIVATE_KEY_BLOCK, PPK_PRIVATE_LINES):
            replay.apply(pattern, lambda value: redact_secret_store_text(path, value))
    if replay.lost or replay.text != expected:
        return None
    spans: list[tuple[int, int, str]] = []
    for start, end, original_start, original_end in replay.spans:
        spans.append((original_start, original_end, replay.text[start:end]))
    return spans


class _OfficeRun(NamedTuple):
    text: str
    deleted: bool
    """A ``w:delText`` run: labelled as a tracked deletion in the preview."""
    group: int | None
    """Search-text deletion span within the paragraph (a ``w:del`` element or a stray ``w:delText``); ``None``: live text."""


def _office_runs(node: ET.Element) -> list[_OfficeRun]:
    """The paragraph's text runs in source order, without inventing spaces between formatting changes."""
    runs: list[_OfficeRun] = []
    groups = 0
    stack: list[tuple[ET.Element, int | None]] = [(child, None) for child in reversed(node)]
    while stack:
        child, group = stack.pop()
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "p":
            continue  # WHY: A nested paragraph supplies its own evidence text, not its anchor's.
        if group is None and tag in {"del", "delText"}:
            # WHY: Keep deleted evidence separate for search, without splitting its formatting runs.
            group = groups
            groups += 1
        stack.extend((item, group) for item in reversed(child))
        match tag:
            case "t" | "delText":
                text = child.text or ""
            case "tab":
                text = "\t"
            case "br" | "cr":
                text = "\n"
            case _:
                continue
        if text:
            runs.append(_OfficeRun(text, tag == "delText", group))
    return runs


def _docx_text(path: Path, root: ET.Element, *, include_layout: bool) -> tuple[str, bool]:
    """``(text, masked)`` of ``word/document.xml``.

    Search text: live text, then each tracked deletion and field code as its own span. Preview:
    deletions labelled in place. Secrets are masked in the source-order text (a secret can span live
    and deleted runs), the search text (where a replaced key no longer touches its replacement) and
    the run-by-run text (where runs glued without a separator split apart), before the labels go in.
    """
    runs: list[_OfficeRun] = []
    paragraphs: list[range] = []
    groups: dict[tuple[int, int], list[int]] = {}
    for number, paragraph in enumerate(root.iterfind(".//{*}p")):
        start = len(runs)
        for run in _office_runs(paragraph):
            if run.group is not None:
                groups.setdefault((number, run.group), []).append(len(runs))
            runs.append(run)
        paragraphs.append(range(start, len(runs)))
    # WHY: field codes are search text only, but they are masked with the preview too, so both outputs of
    # the same evidence are masked against the same reading orders.
    instructions = list(_docx_field_instructions(root))
    texts = [run.text for run in runs] + instructions
    has_deletions = any("".join(texts[index] for index in members).strip() for members in groups.values())
    live = [[index for index in span if runs[index].group is None] for span in paragraphs]

    def joined(source: Sequence[str], spans: Sequence[Sequence[int]], separator: str) -> list[_MaskItem]:
        order: list[_MaskItem] = []
        for span in spans:
            if "".join(source[index] for index in span).strip():
                if order:
                    order.append((separator, separator))
                order.extend(_Slice(index, 0, len(source[index])) for index in span)
        return order

    def search_order(source: Sequence[str]) -> list[_MaskItem]:
        sections = [joined(source, live, "\n"), *(joined(source, [members], "") for members in groups.values())]
        sections.extend([_Slice(index, 0, len(source[index]))] for index in range(len(runs), len(source)))
        order: list[_MaskItem] = []
        for section in sections:
            if section:
                if order:
                    order.append(("\n\n", "\n\n"))
                order.extend(section)
        return order

    node_order: list[_MaskItem] = []
    for index, text in enumerate(texts):
        if node_order:
            node_order.append(_NODE_SEPARATOR)
        node_order.append(_Slice(index, 0, len(text)))
    source_order, search = joined(texts, paragraphs, "\n"), search_order(texts)
    result = _mask_units(path, texts, [source_order, search, node_order] if include_layout else [search, source_order, node_order])
    if result is None:
        return WITHHELD_TEXT, True
    texts, masked = result

    def text_of(order: list[_MaskItem]) -> str:
        return "".join(texts[item.unit] if isinstance(item, _Slice) else item[0] for item in order)

    if not include_layout:
        return text_of(search_order(texts)), masked
    if not has_deletions:
        return text_of(joined(texts, live, "\n")), masked
    lines: list[str] = []
    for span in paragraphs:
        pieces: list[str] = []
        in_deletion = False
        for index in span:
            if not texts[index]:
                continue
            if runs[index].deleted != in_deletion:
                in_deletion = runs[index].deleted
                pieces.append("[추적 삭제: " if in_deletion else "]")
            pieces.append(texts[index])
        if in_deletion:
            pieces.append("]")
        if (line := "".join(pieces)).strip():
            lines.append(line)
    return "\n".join(lines), masked


def _docx_field_instructions(root: ET.Element) -> Iterator[str]:
    """Read field codes for search only; join formatting runs within one instruction."""
    parts: list[str] = []
    previous = ""
    for node in root.iter():
        tag = node.tag.rsplit("}", 1)[-1]
        instruction = tag in {"instrText", "delInstrText"}
        # WHY: active and tracked-deleted field codes are separate evidence spans.
        if parts and (tag in {"fldChar", "del", "p", "t", "delText", "tab", "br", "cr"} or (instruction and tag != previous)):
            yield "".join(parts)
            parts.clear()
        if instruction and node.text:
            parts.append(node.text)
            previous = tag
    if parts:
        yield "".join(parts)


def _xlsx_nodes(node: ET.Element | None) -> tuple[str, ...]:
    """Base or formatted cell text, one string per text run; phonetic runs are annotations, not the value."""
    if node is None:
        return ("",)
    pieces: list[str] = []
    for child in node:
        match child.tag.rsplit("}", 1)[-1]:
            case "t":
                pieces.append(child.text or "")
            case "r":
                pieces.append(child.findtext("{*}t") or "")
    return tuple(pieces) or ("",)


def _xlsx_phonetics(node: ET.Element) -> list[str]:
    return [text for item in node.iterfind(".//{*}rPh/{*}t") if (text := (item.text or "").strip())]


class _XlsxCell(NamedTuple):
    address: str | None
    nodes: tuple[str, ...]
    """The displayed value, one string per text run."""
    cached_formula: str
    """The formula of a cell that also has a cached value (search text only)."""
    repeated: bool
    """A shared string an earlier cell already referenced (left out of the search text)."""
    prefix: str = ""
    """``=`` before the formula of a cell without a value: shown, but not part of the formula's own text."""
    shared: int | None = None
    """The shared-string index the value comes from."""


def _xlsx_rows(
    sheet: ET.Element, shared: list[tuple[str, ...]], used_shared: set[int], *, max_chars: int, include_layout: bool,
) -> tuple[list[list[_XlsxCell]], int]:
    """``(rows of cells with a value, remaining budget)``; the budget is charged for the text ``include_layout`` renders."""
    rows: list[list[_XlsxCell]] = []
    for row in sheet.iterfind("./{*}sheetData/{*}row"):
        cells: list[_XlsxCell] = []
        for cell in row.findall("{*}c"):
            value = cell.findtext("{*}v") or ""
            nodes: tuple[str, ...] = (value,)
            repeated = False
            shared_index: int | None = None
            match cell.get("t"):
                case "s":
                    if not re.fullmatch(r"[0-9]{1,12}", value):
                        continue
                    index = int(value)
                    if index >= len(shared):
                        continue
                    repeated = index in used_shared
                    shared_index = index
                    used_shared.add(index)
                    nodes = shared[index]
                    value = "".join(nodes)
                case "inlineStr":
                    nodes = _xlsx_nodes(cell.find("{*}is"))
                    value = "".join(nodes)
            formula = cell.findtext("{*}f") or ""
            cached_formula = formula.strip() if value else ""
            prefix = ""
            if not value and formula:
                # WHY: the formula text is its own XML text node; the ``=`` shown before it is not evidence
                # text, so the node-alone reading order sees the formula as the pre-layout extraction did.
                value, nodes, prefix = f"={formula}", (formula,), "="
            if not value:
                continue
            address = cell.get("r")
            if include_layout:
                max_chars -= len(value) + (len(address) + 2 if address else 0) + 1
            else:
                # WHY: Repeated shared strings can crowd unique evidence out of bounded search text.
                max_chars -= (0 if repeated else len(value) + 1) + (len(cached_formula) + 1 if cached_formula else 0)
            if max_chars < 0:
                raise TextExtractionTooLarge("spreadsheet text exceeds extraction size limit")
            cells.append(_XlsxCell(address, nodes, cached_formula, repeated, prefix, shared_index))
        if cells:
            rows.append(cells)
    return rows, max_chars


XLSX_SHARED_STRINGS = "xl/sharedStrings.xml"
XLSX_WORKBOOK = "xl/workbook.xml"
XLSX_WORKBOOK_RELS = "xl/_rels/workbook.xml.rels"
XLSX_INDEX_PARTS = (XLSX_WORKBOOK, XLSX_WORKBOOK_RELS)


def _part_order(name: str) -> tuple[int, str]:
    """``sheet2.xml`` before ``sheet10.xml``."""
    match = re.search(r"([0-9]{1,12})\.xml$", name)
    return (int(match[1]) if match else 0, name)


def _xlsx_sheet_parts(
    archive: zipfile.ZipFile,
    members: set[str],
    *,
    max_member_bytes: int,
    max_total_bytes: int,
    max_member_count: int,
) -> list[tuple[str, str]]:
    """``(sheet name, part)`` in workbook order, resolved through ``workbook.xml.rels``.

    OOXML worksheet part names are arbitrary (Excel writes ``sheetN.xml``, other producers do
    not). Worksheet parts the workbook does not list follow, labelled by part name.
    """
    sheets: list[tuple[str, str]] = []
    listed: set[str] = set()
    if XLSX_WORKBOOK in members and XLSX_WORKBOOK_RELS in members:
        _check_zip_member_limits(
            archive,
            list(XLSX_INDEX_PARTS),
            max_member_bytes=max_member_bytes,
            max_total_bytes=max_total_bytes,
            max_member_count=max_member_count,
        )
        targets: dict[str, str] = {}
        for rel in safe_xml_fromstring(archive.read(XLSX_WORKBOOK_RELS)).iterfind("{*}Relationship"):
            target = rel.get("Target") or ""
            if rel.get("TargetMode") == "External" or not (rel.get("Type") or "").endswith("/worksheet") or not target:
                continue
            # WHY: The workbook format resolves relative worksheet targets from xl/ and absolute ones from the ZIP root.
            part = posixpath.normpath(target[1:] if target.startswith("/") else posixpath.join("xl", target))
            targets[rel.get("Id") or ""] = part
        for sheet in safe_xml_fromstring(archive.read(XLSX_WORKBOOK)).iterfind("./{*}sheets/{*}sheet"):
            rel_id = next((value for key, value in sheet.attrib.items() if key.startswith("{") and key.endswith("}id")), "")
            part = targets.get(rel_id, "")
            if part in members and part not in listed:
                sheets.append((sheet.get("name") or part, part))
                listed.add(part)
    extra = sorted(
        (name for name in members if re.fullmatch(r"xl/worksheets/[^/]+\.xml", name) and name not in listed),
        key=_part_order,
    )
    return [*sheets, *((name, name) for name in extra)]


def _extract_open_document_text(
    path: Path,
    *,
    max_member_bytes: int = MAX_ZIP_TEXT_MEMBER_BYTES,
    max_total_bytes: int = MAX_ZIP_TEXT_TOTAL_BYTES,
    max_member_count: int = MAX_ZIP_TEXT_MEMBER_COUNT,
) -> str:
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        if "content.xml" not in archive.namelist():
            return ""
        _check_zip_member_limits(
            archive,
            ["content.xml"],
            max_member_bytes=max_member_bytes,
            max_total_bytes=max_total_bytes,
            max_member_count=max_member_count,
        )
        with archive.open("content.xml") as handle:
            return " ".join(_extract_xml_text(handle.read()))


def _extract_xml_text(xml_data: bytes) -> list[str]:
    root = safe_xml_fromstring(xml_data)
    texts = []
    for node in root.iter():
        if node.text and node.text.strip():
            texts.append(node.text.strip())
    return texts


def _extract_pdf_text(
    path: Path,
    *,
    max_stream_decompressed_bytes: int = MAX_PDF_STREAM_DECOMPRESSED_BYTES,
) -> str:
    """Literal strings shown by PDF text objects (``BT`` ... ``ET``).

    Each stream is inflated when it is Flate-compressed (raw otherwise) and
    only strings inside text objects are kept: scanning compressed bytes or
    font/image streams for ``(...)`` produced megabytes of binary noise per
    PDF (and a multi-GB docs index) without adding readable text. A file
    without any stream (rare hand-written PDFs) is still scanned whole.
    """
    data = read_document_bytes(path)
    snippets: list[str] = []
    found_stream = False
    for match in _PDF_STREAM_RE.finditer(data):
        found_stream = True
        stream = match.group(1)
        try:
            content = _decompress_pdf_stream(stream, max_decompressed_bytes=max_stream_decompressed_bytes)
        except zlib.error:
            content = stream
        snippets.extend(_extract_pdf_text_object_strings(content))
    if not found_stream:
        snippets.extend(_extract_pdf_literal_strings(data))
    return " ".join(snippets)


_PDF_TEXT_OBJECT_RE = re.compile(rb"\bBT\b(.*?)\bET\b", re.DOTALL)
_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)


def _extract_pdf_text_object_strings(content: bytes) -> list[str]:
    if b"BT" not in content:
        return []
    found: list[str] = []
    for block in _PDF_TEXT_OBJECT_RE.findall(content):
        found.extend(_extract_pdf_literal_strings(block))
    return found


def _decompress_pdf_stream(stream: bytes, *, max_decompressed_bytes: int) -> bytes:
    if max_decompressed_bytes <= 0:
        return zlib.decompress(stream)
    decompressor = zlib.decompressobj()
    data = decompressor.decompress(stream, max_decompressed_bytes + 1)
    if len(data) > max_decompressed_bytes or decompressor.unconsumed_tail:
        raise TextExtractionTooLarge("pdf stream expands beyond text extraction size limit")
    tail = decompressor.flush()
    if len(data) + len(tail) > max_decompressed_bytes:
        raise TextExtractionTooLarge("pdf stream expands beyond text extraction size limit")
    return data + tail


def _extract_pdf_literal_strings(blob: bytes) -> list[str]:
    found = []
    for raw in re.findall(rb"\((.*?)(?<!\\)\)", blob, re.DOTALL):
        text = (
            raw.replace(b"\\n", b"\n")
            .replace(b"\\r", b"\r")
            .replace(b"\\t", b"\t")
            .replace(b"\\(", b"(")
            .replace(b"\\)", b")")
            .replace(b"\\\\", b"\\")
        )
        cleaned = text.decode("latin-1", errors="ignore").strip()
        if cleaned:
            found.append(cleaned)
    return found


def _extract_rtf_text(path: Path) -> str:
    text = read_document_bytes(path).decode("utf-8", errors="ignore")
    text = re.sub(r"\\'[0-9a-fA-F]{2}", " ", text)
    text = re.sub(r"\\[a-zA-Z]+\d* ?", " ", text)
    text = text.replace("{", " ").replace("}", " ")
    return re.sub(r"\s+", " ", text).strip()


def _extract_eml_text(path: Path) -> str:
    message = email.message_from_bytes(read_document_bytes(path), policy=policy.default)
    return _email_message_to_text(message)


def _extract_mbox_text(path: Path, *, message_limit: int = 25) -> str:
    data = read_document_bytes(path)
    chunks = re.split(rb"\n(?=From [^\n]+\n)", data)
    texts: list[str] = []
    for chunk in chunks[:message_limit]:
        if chunk.startswith(b"From "):
            chunk = chunk.split(b"\n", 1)[1] if b"\n" in chunk else b""
        if not chunk.strip():
            continue
        message = email.message_from_bytes(chunk, policy=policy.default)
        texts.append(_email_message_to_text(message))
    return "\n\n".join(text for text in texts if text)


def _extract_bounded_container_text(path: Path, *, scan_limit: int = BOUNDED_MAIL_CONTAINER_SCAN_LIMIT) -> str:
    blob = _read_prefix(path, scan_limit)
    strings = _unique_strings([*_extract_ascii_strings(blob), *_extract_utf16_strings(blob)])
    return "\n".join(strings)


def _read_prefix(path: Path, limit: int) -> bytes:
    with collection_index.open_content(path) as handle:
        return handle.read(limit)


def _email_message_to_text(message: EmailMessage) -> str:
    header_names = ("From", "To", "Cc", "Bcc", "Subject", "Date", "Message-ID", "In-Reply-To")
    sections: list[str] = []
    for name in header_names:
        value = message.get(name)
        if value:
            sections.append(f"{name}: {value}")
    body_parts: list[str] = []
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_maintype() == "multipart":
                continue
            body = _email_part_to_text(part)
            if body:
                body_parts.append(body)
    else:
        body = _email_part_to_text(message)
        if body:
            body_parts.append(body)
    sections.extend(body_parts)
    return "\n".join(sections)


def _email_part_to_text(part: EmailMessage) -> str:
    content_type = part.get_content_type().lower()
    if content_type not in {"text/plain", "text/html"}:
        return ""
    try:
        content = part.get_content()
    except (LookupError, UnicodeDecodeError):
        payload = part.get_payload(decode=True) or b""
        content = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
    if not isinstance(content, str):
        return ""
    if content_type == "text/html":
        return _strip_markup(content)
    return content.strip()


def _extract_ascii_strings(blob: bytes, *, min_chars: int = 5) -> list[str]:
    strings: list[str] = []
    current = bytearray()
    for byte in blob:
        if 32 <= byte <= 126:
            current.append(byte)
            continue
        if len(current) >= min_chars:
            strings.append(current.decode("ascii", errors="ignore"))
        current.clear()
    if len(current) >= min_chars:
        strings.append(current.decode("ascii", errors="ignore"))
    return strings


def _extract_utf16_strings(blob: bytes, *, min_chars: int = 4) -> list[str]:
    strings: list[str] = []
    for start in (0, 1):
        current = bytearray()
        for index in range(start, len(blob) - 1, 2):
            value = int.from_bytes(blob[index : index + 2], "little", signed=False)
            if 32 <= value <= 126:
                current.extend(blob[index : index + 2])
                continue
            if len(current) >= min_chars * 2:
                strings.append(current.decode("utf-16le", errors="ignore").strip())
            current.clear()
        if len(current) >= min_chars * 2:
            strings.append(current.decode("utf-16le", errors="ignore").strip())
    return strings


def _unique_strings(values: list[str]) -> list[str]:
    unique: list[str] = []
    seen: set[str] = set()
    for value in values:
        cleaned = " ".join(value.split()).strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        unique.append(cleaned)
        if len(unique) >= 500:
            break
    return unique


def _strip_markup(text: str) -> str:
    text = re.sub(r"<script\b.*?</script>", " ", text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<style\b.*?</style>", " ", text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def build_preview(text: str, keyword: str, radius: int = 80) -> str:
    # Match offsets come from normalized (NFC + casefold) text, whose length can
    # differ from ``text``; locate_normalized maps the span onto the NFC form of
    # the text, so the preview is cut from that form (== ``text`` when NFC).
    located = locate_normalized(text, keyword)
    if located is None:
        return normalize_nfc(text[: radius * 2]).strip()
    display, index, match_end = located
    start = max(0, index - radius)
    end = min(len(display), match_end + radius)
    preview = display[start:end].strip()
    return preview.replace("\n", " ")
