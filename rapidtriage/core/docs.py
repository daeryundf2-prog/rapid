from __future__ import annotations

import datetime as dt
import email
import hashlib
import heapq
import html
import json
import os
import platform
import posixpath
import re
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from email.message import EmailMessage
from pathlib import Path
from typing import NamedTuple, Protocol, TextIO
from xml.etree import ElementTree as ET

from ..artifacts import all_providers, collect_cached
from ..artifacts.email_charset import MAIL_POLICY, mail_part_text, repair_mail_header
from ..artifacts.windows.antiforensics import redact_recovery_key_text
from ..artifacts.windows.system_extras import (
    is_secret_store_path,
    redact_secret_store_text,
)
from . import collection_index
from .artifacts import UNREADABLE_PARTIAL_STATUS, checked_artifact_row
from .atomic_files import atomic_write
from .collection_scope import capture_provider_decoders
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
    rtf_text,
)
from .doc_text import (
    finalize as finalize_document_text,
)
from .files import file_time_origin_for_input_kind, is_tool_output_dir
from .input_root import InputRoot, resolve_input_root
from .json_safe import escape_lone_surrogates, json_default
from .link_safe_walk import RootLinkGuard
from .models import DocumentCandidate, DocumentMatch
from .native_engines import decoder_history
from .provider_progress import PROVIDER_SCAN_REPORT_EVERY
from .rules import RuleSet, _extract_pdf_literal_strings, annotate_docs_payload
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
        started_at = dt.datetime.now(dt.timezone.utc).isoformat()
        with capture_provider_decoders() as counts:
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
        payload["decoder_history"] = decoder_history(counts, started_at)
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
        except Exception as exc:
            # WHY: documents are evidence bytes in any state of damage, and the libraries that read them raise
            # any type (email.headerregistry: AttributeError; ZIP codecs: LZMAError, RuntimeError). The document
            # is listed with its error; the other documents are still read.
            result = DocumentText("", status="error", reason=f"{type(exc).__name__}: {exc}")
            extraction_error = f"{type(exc).__name__}: {exc}"
            reason = ("changed-during-collection" if isinstance(exc, collection_index.ChangedDuringCollectionError)
                      else "text-extraction-failed")
            extraction_errors.append(document_extraction_error(candidate, reason, exc, recoverable=True))
        text = str(escape_lone_surrogates(result.text)[0])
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
    indexed_document_count = 0
    for document_id, candidate in enumerate(candidates):
        text = text_by_path.get(candidate.path, "")
        if text:
            indexed_document_count += 1
        token_counts = Counter(tokenize_index_terms(text))
        token_count = sum(token_counts.values())
        total_occurrences += token_count
        documents.append(
            {
                "id": document_id,
                "path": candidate.path,
                "kind": candidate.kind,
                "size": candidate.size,
                "modified_at": candidate.modified_at,
                "text_sha256": hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest(),
                "text_length": len(text),
                "token_count": token_count,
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
            "indexed_document_count": indexed_document_count,
            "term_count": len(postings),
            "token_occurrence_count": total_occurrences,
        },
        "documents": documents,
        "terms": postings,
    }


def tokenize_index_terms(text: str) -> list[str]:
    # Tokenize the NFC form (NFD combining marks are not ``\w`` and would split
    # words), then casefold each token; queries go through the same function.
    return [match[0].casefold()[:256] for match in DOCS_INDEX_TOKEN_PATTERN.finditer(normalize_nfc(text))]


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
    counts_by_doc: dict[int, dict[str, int]] = {}
    # Parser-quality r2: the index stores whole tokens only ("근로계약서를"),
    # so a query term is also matched inside longer indexed tokens
    # (substring over the vocabulary; Korean particles/compounds).
    expansions, expansion_truncated = expand_index_query_terms(query_terms, terms)
    for term in query_terms:
        for indexed_term in expansions.get(term, [term]):
            rows = terms.get(indexed_term)
            if not isinstance(rows, list):
                continue
            for posting in rows:
                if not isinstance(posting, dict):
                    continue
                document_id = int(posting.get("document_id", -1))
                if document_id not in documents:
                    continue
                count = max(0, int(posting.get("count") or 0))
                counts = counts_by_doc.setdefault(document_id, {})
                counts[term] = counts.get(term, 0) + count

    # WHY: each result's SHA-256 includes matched terms in query order. Keep that insertion
    # order while accumulating counts, then materialize only the requested rows.
    ranked = heapq.nsmallest(
        effective_limit,
        counts_by_doc,
        key=lambda doc_id: (-sum(counts_by_doc[doc_id].values()), str(documents[doc_id].get("path", "")), doc_id),
    )
    results = []
    for document_id in ranked:
        document = documents[document_id]
        counts = counts_by_doc[document_id]
        result_core = {
            "document_id": document_id,
            "source_locator": f"docs-index://document/{document_id}",
            "path": document.get("path"),
            "kind": document.get("kind"),
            "size": document.get("size"),
            "modified_at": document.get("modified_at"),
            "text_sha256": document.get("text_sha256"),
            "text_length": document.get("text_length"),
            "token_count": document.get("token_count"),
            "unique_token_count": document.get("unique_token_count"),
            "score": sum(counts.values()),
            "matched_terms": [{"term": term, "count": count} for term, count in counts.items()],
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

    # WHY: a term matching only documents past the result limit is in the evidence; it is not a missing term.
    found_terms = {term for counts in counts_by_doc.values() for term in counts}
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
        "matched_document_count": len(counts_by_doc),
        "returned_result_count": len(results),
        "truncated": len(counts_by_doc) > len(results),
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


def _write_compact_docs_index(payload: dict[str, object], handle: TextIO) -> None:
    """Encode bounded batches with the same separators and order as json.dump."""
    encode = json.JSONEncoder(ensure_ascii=False, default=json_default).encode

    def write_rows(rows: object) -> None:
        batch_size = 1024
        if not isinstance(rows, list) or len(rows) <= batch_size:
            handle.write(encode(rows))
            return
        handle.write("[")
        for start in range(0, len(rows), batch_size):
            if start:
                handle.write(", ")
            handle.write(encode(rows[start : start + batch_size])[1:-1])
        handle.write("]")

    def write_object(fields: dict, *, root: bool) -> None:
        if any(not isinstance(key, str) for key in fields):
            json.dump(fields, handle, ensure_ascii=False, default=json_default)
            return
        handle.write("{")
        for index, (key, value) in enumerate(fields.items()):
            if index:
                handle.write(", ")
            handle.write(encode(key) + ": ")
            if root and key == "terms" and isinstance(value, dict):
                write_object(value, root=False)
            else:
                write_rows(value)
        handle.write("}")

    write_object(payload, root=True)


def write_result(payload: dict[str, object], output: Path, *, indent: int | None = 2) -> None:
    """Replace ``output`` with ``payload`` as JSON, atomically and durably (:func:`atomic_write`)."""
    try:
        _write_result(payload, output, indent=indent)
    except UnicodeEncodeError:
        # WHY: evidence names and texts can hold a lone UTF-16 surrogate (NTFS names, JSON cut inside an emoji),
        # which UTF-8 output cannot; it is written as its \udXXX text instead of losing the whole output.
        _write_result(escape_lone_surrogates(payload)[0], output, indent=indent)


def _write_result(payload: dict[str, object], output: Path, *, indent: int | None) -> None:
    def fill(handle: TextIO) -> None:
        if indent is None and payload.get("command") == "docs-index":
            _write_compact_docs_index(payload, handle)
        else:
            json.dump(payload, handle, ensure_ascii=False, indent=indent, default=json_default)
        handle.write("\n")

    atomic_write(output, fill)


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
    if masked:
        return text, True
    redacted = redact_document_text(path, text)
    return redacted, redacted != text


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
    """``(text, masked)``: ``masked`` when the extractor returned text it already redacted."""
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


OFFICE_SECRET_NOTICE = "비밀값이 있어 추적 삭제·셀 위치를 구분해 표시하지 않습니다(삭제된 텍스트 포함)"
OFFICE_UNMASKED_SECRET_NOTICE = (
    "비밀값으로 보이는 값이 있어 추적 삭제·셀 위치를 구분해 표시하지 않습니다(삭제된 텍스트 포함). 그 값이 가려지지 않았을 수 있습니다"
)
# WHY: carved or partly recovered Office evidence often holds a ZIP member that only the labelled layout reads (the
# XLSX workbook index, a worksheet part without the ``sheet`` prefix) and that cannot be read in some way: malformed
# or DTD XML, an unknown encoding, a bad CRC or compressed stream, an unsupported compression method, an encryption
# flag, or a damaged central directory that overstates its size or adds members past the count limit. Main's flat
# extraction never reads such a member, so the document keeps main's flat text. The extraction still fails on what
# the parts main reads cause by themselves (their size limits, the preview's expansion guard) and on a file changing
# during collection.
OFFICE_FLAT_TEXT_PARTS = {
    "docx": ("word/document",),
    "pptx": ("ppt/slides/slide",),
    "xlsx": ("xl/sharedStrings.xml", "xl/worksheets/sheet"),
}


class _OfficeText(NamedTuple):
    """One Office document's labelled preview, its search text, and the other texts read for secrets."""

    preview: str
    search: str
    readings: list[str]


def _extract_office_open_xml_text(
    path: Path,
    kind: str,
    *,
    max_member_bytes: int = MAX_ZIP_TEXT_MEMBER_BYTES,
    max_total_bytes: int = MAX_ZIP_TEXT_TOTAL_BYTES,
    max_member_count: int = MAX_ZIP_TEXT_MEMBER_COUNT,
    include_layout: bool = False,
) -> tuple[str, bool]:
    """``(text, masked)``: the preview with part, cell and revision labels (``include_layout``) or the search text.

    When the redactor finds a secret in any reading of the document, both are main's flat text instead (every
    XML text node space-joined, as the extraction before these labels), redacted the same way, and ``masked``
    says whether that redaction changed it, as it did there.
    """
    limits = {"max_member_bytes": max_member_bytes, "max_total_bytes": max_total_bytes, "max_member_count": max_member_count}
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        flat = _office_flat_text(archive, kind, **limits)
        try:
            office: _OfficeText | None = _office_layout(archive, kind, include_layout=include_layout, **limits)
        except collection_index.ChangedDuringCollectionError:
            raise
        except Exception:
            office = None
        if office is None:
            # WHY: rerunning the layout over the ZIP parts main reads raises only what those parts cause by themselves;
            # it runs after the handler so the failed layout's parsed parts are freed first.
            _office_layout(archive, kind, include_layout=include_layout, main_parts_only=True, **limits)
            office = _OfficeText(flat, flat, [])
    readings = (flat, *office.readings)
    if not is_secret_store_path(path) and any(_reveals_secret(path, text) for text in readings):
        # WHY: run boundaries split or glue secret evidence differently in each reading order, so a document
        # holding a secret in any of them is shown as the flat text, redacted exactly as before the labels.
        masked = redact_document_text(path, flat)
        if not include_layout:
            return masked, masked != flat
        # WHY: when only another reading order shows the secret, the flat redaction may leave that evidence visible.
        notice = OFFICE_SECRET_NOTICE if masked != flat else OFFICE_UNMASKED_SECRET_NOTICE
        return f"{notice}\n\n{masked}", masked != flat
    return (office.preview if include_layout else office.search), False


def _reveals_secret(path: Path, text: str) -> bool:
    """The redactor changes ``text`` or its whitespace-collapsed form."""
    return any(candidate and redact_document_text(path, candidate) != candidate for candidate in (text, " ".join(text.split())))


def _office_flat_text(archive: zipfile.ZipFile, kind: str, *, max_member_bytes: int, max_total_bytes: int, max_member_count: int) -> str:
    """Every non-blank XML text node of the document parts, stripped and space-joined in archive order."""
    names = [
        name for name in archive.namelist()
        if name.endswith(".xml") and name.startswith(OFFICE_FLAT_TEXT_PARTS[kind]) and (kind != "docx" or _DOCX_BODY_RE.fullmatch(name))
    ]
    _check_zip_member_limits(
        archive, names, max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes, max_member_count=max_member_count,
    )
    return " ".join(text for name in names for text in _extract_xml_text(archive.read(name)))


# WHY: the OOXML format names the body part through a relationship; Word for the web writes word/document2.xml.
_DOCX_BODY_RE = re.compile(r"word/document[0-9]*\.xml")


def _office_layout(
    archive: zipfile.ZipFile,
    kind: str,
    *,
    include_layout: bool,
    max_member_bytes: int,
    max_total_bytes: int,
    max_member_count: int,
    main_parts_only: bool = False,
) -> _OfficeText:
    """The labelled preview and search text. ``main_parts_only`` reads, once each and labelled by part name, only
    the worksheets both main's flat extraction and the layout read, without the workbook index, so it charges the
    preview's expansion guard no more than the intact layout does."""
    members = set(archive.namelist())
    if kind == "xlsx" and main_parts_only:
        sheets = [(name, name) for name in sorted(members, key=_part_order) if re.fullmatch(r"xl/worksheets/sheet[^/]*\.xml", name)]
    elif kind == "xlsx":
        sheets = _xlsx_sheet_parts(
            archive, members, max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes, max_member_count=max_member_count,
        )
    else:
        part_pattern = _DOCX_BODY_RE if kind == "docx" else re.compile(r"ppt/slides/slide[^/]*\.xml")
        sheets = [(name, name) for name in sorted(members, key=_part_order) if part_pattern.fullmatch(name)]
    # WHY: like main's extraction, the count and total limits cover the ZIP text parts; the workbook index is checked alone.
    names = [part for _, part in sheets]
    has_shared = kind == "xlsx" and XLSX_SHARED_STRINGS in members
    if has_shared:
        names.append(XLSX_SHARED_STRINGS)
    _check_zip_member_limits(
        archive, names, max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes, max_member_count=max_member_count,
    )
    if kind == "docx":
        return _docx_text(safe_xml_fromstring(archive.read(sheets[0][1]))) if sheets else _OfficeText("", "", [])
    shared: list[tuple[str, ...]] = []
    phonetics: list[str] = []
    if has_shared:
        strings = safe_xml_fromstring(archive.read(XLSX_SHARED_STRINGS))
        shared = [_xlsx_nodes(item) for item in strings.findall("{*}si")]
        phonetics.extend(_xlsx_phonetics(strings))
    used_shared: set[int] = set()
    sections: list[str] = []
    layouts: list[str] = []
    display: list[str] | None = []
    alone: list[str] = []
    nodes: list[str] = []
    remaining = display_budget = max_total_bytes or MAX_EXTRACT_TEXT_BYTES
    for label, name in sheets:
        root = safe_xml_fromstring(archive.read(name))
        if kind == "pptx":
            paragraphs = [[run.text for run in _office_runs(paragraph)] for paragraph in root.iterfind(".//{*}p")]
            body = "\n".join(text for runs in paragraphs if (text := "".join(runs)).strip())
            if body:
                sections.append(body)
                layouts.append(f"{name.rsplit('/', 1)[-1]}\n{body}")
            nodes.extend(run for runs in paragraphs for run in runs)
            continue
        heading = name if label == name else f"{label} ({name})"
        # WHY: search text carries no headings, so charging them would make the guard depend on the ZIP part order.
        charge = len(heading) + 2 if include_layout else 0
        rows, sheet_budget = _xlsx_rows(root, shared, used_shared, max_chars=remaining - charge, include_layout=include_layout)
        phonetics.extend(_xlsx_phonetics(root))
        cells = [cell for row in rows for cell in row]
        values = [
            value
            for cell in cells
            for value in ([cell.cached_formula] if cell.cached_formula else []) + ([] if cell.repeated else [cell.value.strip()])
        ]
        if cells if include_layout else values:
            remaining = sheet_budget
        if values:
            sections.append(" ".join(values))
        if cells and include_layout:
            lines = ("\t".join(f"{cell.address}: {cell.value}" if cell.address else cell.value for cell in row) for row in rows)
            layouts.append("\n".join([heading, *lines]))
        if display is not None and cells:
            display_budget -= sum(len(cell.value) + 1 for cell in cells)
            # WHY: the display order repeats every shared-string reference of the evidence, which the search
            # text's byte budget does not bound; past that budget it is not read for secrets.
            display = [*display, " ".join(cell.value.strip() for cell in cells)] if display_budget >= 0 else None
        alone.extend(cell.value.strip() for cell in cells if not cell.repeated)
        nodes.extend(node for cell in cells if not cell.repeated for node in cell.nodes)
    # WHY: Unreferenced shared strings can retain evidence of earlier edits or text
    # from unreadable sheets, so keep them searchable after the sheet contents.
    unused = [(text, runs) for index, runs in enumerate(shared) if index not in used_shared and (text := "".join(runs).strip())]
    tails: list[str] = []
    if unused:
        tails.append(" ".join(text for text, _ in unused))
        layouts.append("\n".join([f"{XLSX_SHARED_STRINGS} (셀이 참조하지 않는 공유 문자열)", *(text for text, _ in unused)]))
        alone.extend(text for text, _ in unused)
        nodes.extend(run for _, runs in unused for run in runs)
    if phonetics:
        tails.append(" ".join(phonetics))
        layouts.append("\n".join(["발음 주석 (셀 값 아님)", *phonetics]))
        alone.extend(phonetics)
    search = "\n\n".join([*sections, *tails])
    readings = [search, "\n\n".join(alone), "\n\n".join(nodes)]
    if display is not None:
        readings.append("\n\n".join([*display, *tails]))
    return _OfficeText("\n\n".join(layouts) if layouts else search, search, readings)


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


def _docx_text(root: ET.Element) -> _OfficeText:
    """``word/document.xml``: preview with deletions labelled in place; search text with the live text, then
    each tracked deletion and field code as its own span."""
    paragraphs: list[list[_OfficeRun]] = []
    deletions: dict[tuple[int, int], list[str]] = {}
    for number, paragraph in enumerate(root.iterfind(".//{*}p")):
        paragraphs.append(_office_runs(paragraph))
        for run in paragraphs[-1]:
            if run.group is not None:
                deletions.setdefault((number, run.group), []).append(run.text)
    instructions = list(_docx_field_instructions(root))
    source = "\n".join(text for paragraph in paragraphs if (text := "".join(run.text for run in paragraph)).strip())
    body = "\n".join(
        text for paragraph in paragraphs if (text := "".join(run.text for run in paragraph if run.group is None)).strip()
    )
    deleted = [text for pieces in deletions.values() if (text := "".join(pieces)).strip()]
    search = "\n\n".join([*([body] if body else []), *deleted, *instructions])
    readings = [source, search, "\n\n".join([*(run.text for paragraph in paragraphs for run in paragraph), *instructions])]
    if not deleted:
        return _OfficeText(body, search, readings)
    lines: list[str] = []
    for paragraph in paragraphs:
        pieces: list[str] = []
        in_deletion = False
        for run in paragraph:
            if run.deleted != in_deletion:
                in_deletion = run.deleted
                pieces.append("[추적 삭제: " if in_deletion else "]")
            pieces.append(run.text)
        if in_deletion:
            pieces.append("]")
        if (line := "".join(pieces)).strip():
            lines.append(line)
    return _OfficeText("\n".join(lines), search, readings)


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
    value: str
    nodes: tuple[str, ...]
    """The value, one string per text run."""
    cached_formula: str
    """The formula of a cell that also has a cached value (search text only)."""
    repeated: bool
    """A shared string an earlier cell already referenced (left out of the search text)."""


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
            match cell.get("t"):
                case "s":
                    if not re.fullmatch(r"[0-9]{1,12}", value):
                        continue
                    index = int(value)
                    if index >= len(shared):
                        continue
                    repeated = index in used_shared
                    used_shared.add(index)
                    nodes = shared[index]
                    value = "".join(nodes)
                case "inlineStr":
                    nodes = _xlsx_nodes(cell.find("{*}is"))
                    value = "".join(nodes)
            formula = cell.findtext("{*}f") or ""
            cached_formula = formula.strip() if value else ""
            if not value and formula:
                value, nodes = f"={formula}", (formula,)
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
            cells.append(_XlsxCell(address, value, nodes, cached_formula, repeated))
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
    if XLSX_WORKBOOK in members and XLSX_WORKBOOK_RELS in members:
        try:
            _check_zip_member_limits(
                archive,
                list(XLSX_INDEX_PARTS),
                max_member_bytes=max_member_bytes,
                max_total_bytes=max_total_bytes,
                max_member_count=max_member_count,
            )
            sheets = _xlsx_listed_sheets(archive, members)
        except collection_index.ChangedDuringCollectionError:
            raise
        except Exception:
            # WHY: a workbook index damaged in recovered evidence in any way, its size limit included, loses only
            # sheet names and order; worksheets follow by part name.
            sheets = []
    listed = {part for _, part in sheets}
    extra = sorted(
        (name for name in members if re.fullmatch(r"xl/worksheets/[^/]+\.xml", name) and name not in listed),
        key=_part_order,
    )
    return [*sheets, *((name, name) for name in extra)]


def _xlsx_listed_sheets(archive: zipfile.ZipFile, members: set[str]) -> list[tuple[str, str]]:
    """``(sheet name, part)`` for each workbook sheet whose relationship names a part in the archive."""
    targets: dict[str, str] = {}
    for rel in safe_xml_fromstring(archive.read(XLSX_WORKBOOK_RELS)).iterfind("{*}Relationship"):
        target = rel.get("Target") or ""
        if rel.get("TargetMode") == "External" or not (rel.get("Type") or "").endswith("/worksheet") or not target:
            continue
        # WHY: The workbook format resolves relative worksheet targets from xl/ and absolute ones from the ZIP root.
        part = posixpath.normpath(target[1:] if target.startswith("/") else posixpath.join("xl", target))
        targets[rel.get("Id") or ""] = part
    sheets: list[tuple[str, str]] = []
    listed: set[str] = set()
    for sheet in safe_xml_fromstring(archive.read(XLSX_WORKBOOK)).iterfind("./{*}sheets/{*}sheet"):
        rel_id = next((value for key, value in sheet.attrib.items() if key.startswith("{") and key.endswith("}id")), "")
        part = targets.get(rel_id, "")
        if part in members and part not in listed:
            sheets.append((sheet.get("name") or part, part))
            listed.add(part)
    return sheets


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
            return _open_document_text(handle.read())


def _open_document_text(xml_data: bytes) -> str:
    """``content.xml`` with one line per paragraph; text an inline element is followed by belongs to its paragraph."""
    blocks: list[list[str]] = [[]]
    stack: list[tuple[ET.Element, list[str], bool]] = [(safe_xml_fromstring(xml_data), blocks[0], False)]
    while stack:
        node, block, is_tail = stack.pop()
        if is_tail:
            block.append(node.tail or "")
            continue
        namespace, _, name = node.tag.rpartition("}")
        # WHY: the OpenDocument format marks inline text with elements of its text namespace; a paragraph, or
        # an element of another namespace (frame, annotation, author), holds text of its own.
        if name in {"p", "h"} or not namespace.endswith("text:1.0"):
            block = []
            blocks.append(block)
        block.append({"tab": "\t", "s": " ", "line-break": "\n"}.get(name, "") + (node.text or ""))
        for child in reversed(node):
            stack.append((child, block, True))
            stack.append((child, block, False))
    return "\n".join(text for block in blocks if (text := "".join(block).strip()))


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


def _extract_rtf_text(path: Path) -> str:
    return rtf_text(read_document_bytes(path))


def _extract_eml_text(path: Path) -> str:
    message = email.message_from_bytes(read_document_bytes(path), policy=MAIL_POLICY)
    return _email_message_to_text(message)


def _extract_mbox_text(path: Path) -> str:
    data = read_document_bytes(path)
    chunks = re.split(rb"\n(?=From [^\n]+\n)", data)
    texts: list[str] = []
    for chunk in chunks:
        if chunk.startswith(b"From "):
            chunk = chunk.split(b"\n", 1)[1] if b"\n" in chunk else b""
        if not chunk.strip():
            continue
        message = email.message_from_bytes(chunk, policy=MAIL_POLICY)
        texts.append(_email_message_to_text(message))
    return "\n\n".join(text for text in texts if text)


def _extract_bounded_container_text(path: Path, *, scan_limit: int = BOUNDED_MAIL_CONTAINER_SCAN_LIMIT) -> str:
    blob = _read_prefix(path, scan_limit)
    strings = _unique_strings([*_extract_ascii_strings(blob), *_extract_utf16_strings(blob)])
    return "\n".join(strings)


def _read_prefix(path: Path, limit: int) -> bytes:
    with collection_index.open_content(path) as handle:
        return handle.read(limit)


def _email_header_lines(message: EmailMessage) -> list[str]:
    lines: list[str] = []
    for name in ("From", "To", "Cc", "Bcc", "Subject", "Date", "Message-ID", "In-Reply-To"):
        try:
            value = str(message.get(name) or "")
        except Exception:
            # WHY: email.headerregistry raises AttributeError or IndexError on some malformed address headers;
            # the raw header is still evidence.
            raw = next((str(item) for key, item in message.raw_items() if key.lower() == name.lower()), "")
            value = repair_mail_header(name, raw)
        if value:
            lines.append(f"{name}: {value}")
    return lines


def _email_message_to_text(message: EmailMessage) -> str:
    sections = _email_header_lines(message)
    for part in message.walk():
        if part is not message:
            # WHY: a forwarded mail (message/rfc822 part) is a message of its own; its headers name its sender and subject in the evidence.
            sections.extend(_email_header_lines(part))
        if body := _email_part_to_text(part):
            sections.append(body)
    return "\n".join(sections)


def _email_part_to_text(part: EmailMessage) -> str:
    content_type = part.get_content_type().lower()
    if content_type not in {"text/plain", "text/html"}:
        return ""
    content = mail_part_text(part)
    return _strip_markup(content) if content_type == "text/html" else content.strip()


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
    for name in ("script", "style"):
        # WHY: only bytes before the last closing tag can be such an element. Without this bound each unclosed
        # opening tag of a damaged or hostile evidence file scans to the end of the file (quadratic time).
        end = max((match.end() for match in re.finditer(rf"</{name}>", text, re.IGNORECASE)), default=0)
        text = re.sub(rf"<{name}\b.*?</{name}>", " ", text[:end], flags=re.IGNORECASE | re.DOTALL) + text[end:]
    end = text.rfind(">") + 1
    text = html.unescape(re.sub(r"<[^>]+>", " ", text[:end]) + text[end:])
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
