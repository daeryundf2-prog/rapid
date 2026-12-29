"""Document candidates and the keyword search over their text."""

from __future__ import annotations

import datetime as dt
import os
import stat as stat_mode
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path

from .. import collection_index
from ..collector_errors import (
    UNREAD_REASONS,
    classify_collector_error,
    failed_read_reason,
    is_recycle_record,
)
from ..doc_text import DocumentText
from ..extraction_failures import (
    ZERO_BYTE_SOURCE_ID,
    is_extraction_root,
    iter_extraction_sidecar_files,
    normalize_relative_key,
)
from ..files import file_time_origin_for_input_kind, is_tool_output_dir
from ..files.candidates import TIME_ORIGIN_LISTING
from ..input_root import InputRoot, resolve_input_root
from ..link_safe_walk import RootLinkGuard
from ..models import DocumentCandidate, DocumentMatch
from ..no_content import EMPTY_FILE_REASON, is_companion_file
from ..provider_progress import (
    PROVIDER_SCAN_REPORT_EVERY,
    CountMessage,
    stage_cancelled,
)
from ..pst.mailbox import MAILBOX_SUFFIXES, split_item_path
from ..read_ahead import READERS, read_ahead
from ..rules import RuleSet, annotate_docs_payload
from ..textnorm import locate_normalized, normalize_nfc, normalize_search_text
from .archive_members import ArchiveScan, ContainerDocuments, split_member_path
from .extraction import DOCUMENT_READ_ERRORS, extract_document_text
from .formats import (
    LISTED_DOC_EXTS,
    MAX_EXTRACT_TEXT_BYTES,
    MAX_PDF_STREAM_DECOMPRESSED_BYTES,
    MAX_ZIP_TEXT_MEMBER_BYTES,
    MAX_ZIP_TEXT_TOTAL_BYTES,
    SUPPORTED_DOC_EXTS,
    TextExtractionTooLarge,
)
from .mailbox_members import MAILBOX_ITEM_TIME_ORIGIN, MailboxScan
from .manifest import build_manifest, build_manifest_summary

DocsProgress = Callable[[int, str], None]
"""``(documents extracted so far, Korean phase message)`` of a docs search (run progress)."""

READ_AHEAD_MAX_BYTES = 4 * 1024 * 1024
"""Largest document read before its turn, so that waiting texts stay a small part of the run's memory."""

TEXT_STATUS_CANCELLED = "cancelled"
"""``text_status`` of a listed document whose text a cancelled docs stage did not read."""
CANCELLED_TEXT_REASON = "실행 중 취소: 본문을 추출하지 않음"


def scan_document_candidates(
    root: InputRoot | Path,
    limit: int = 0,
    *,
    on_progress: DocsProgress | None = None,
    archives: ContainerDocuments | None = None,
    archive_scan: ArchiveScan | None = None,
    mailbox_scan: MailboxScan | None = None,
) -> list[DocumentCandidate]:
    """Every document below ``root``, every document inside its ZIP files (``archive.zip::member``) and every item of
    its Outlook mailboxes (``mail.pst::folder/0x200024``), also of those inside a ZIP file."""
    archives = archives if archives is not None else ContainerDocuments()
    with archives:
        candidates = _scan_candidates(root, limit, on_progress, archives, archive_scan or ArchiveScan(), mailbox_scan or MailboxScan())
    if not stage_cancelled():
        candidates.extend(_listed_empty_documents(resolve_input_root(root).root_path))
    return candidates[:limit] if limit else candidates


def _listed_empty_documents(root: Path) -> Iterator[DocumentCandidate]:
    """Documents of 0 bytes that Sleuth Kit writes no copy of: the image extraction only lists them, as the file list does."""
    # WHY: a run profile can read one folder of the extracted evidence tree; the listing names files from its root.
    inside = is_extraction_root(root.parent)
    tree = root.parent if inside else root
    scope = f"{normalize_relative_key(root.name)}/" if inside else ""
    for listed in iter_extraction_sidecar_files(tree):
        suffix = Path(listed.relative_path).suffix.lower()
        if listed.source_id != ZERO_BYTE_SOURCE_ID or suffix not in LISTED_DOC_EXTS:
            continue
        if not normalize_relative_key(listed.relative_path).startswith(scope):
            continue
        path = tree.joinpath(*listed.relative_path.strip("/").split("/"))
        if collection_index.present(path):
            continue
        yield DocumentCandidate(
            path=str(path),
            kind=suffix.lstrip("."),
            size=0,
            modified_at=listed.modified_at or "",
            modified_at_origin=TIME_ORIGIN_LISTING,
            text_status="no-text",
            text_reason=EMPTY_FILE_REASON,
        )


def _scan_candidates(
    root: InputRoot | Path,
    limit: int,
    on_progress: DocsProgress | None,
    archives: ContainerDocuments,
    archive_scan: ArchiveScan,
    mailbox_scan: MailboxScan,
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
            if stage_cancelled():
                return candidates
            seen += 1
            if on_progress is not None and seen % PROVIDER_SCAN_REPORT_EVERY == 0:
                on_progress(0, f"문서 후보 찾는 중 · 파일 {seen:,}개 확인 · 후보 {len(candidates):,}개")
            path = Path(dirpath) / name
            suffix = path.suffix.lower()
            if suffix not in LISTED_DOC_EXTS and suffix != ".zip":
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
            if not stat_mode.S_ISREG(stat.st_mode):
                # WHY: opening a named pipe of the evidence blocks until a writer comes; a cancel cannot reach a reader stuck in open(2).
                candidates.append(_special_file_candidate(path, suffix, stat, origin))
                if limit and len(candidates) >= limit:
                    return candidates
                continue
            if is_companion_file(path):
                continue
            if suffix == ".zip":
                if not stat.st_size:
                    continue
                for member in archive_scan.candidates(path, archives):
                    for candidate in _member_candidates(member, archives, mailbox_scan):
                        candidates.append(candidate)
                        if limit and len(candidates) >= limit:
                            return candidates
                continue
            if suffix in MAILBOX_SUFFIXES and stat.st_size and not change_reason and not is_recycle_record(path):
                unreadable = mailbox_scan.unreadable_count
                for candidate in mailbox_scan.candidates(path, archives.mailboxes):
                    candidates.append(candidate)
                    if limit and len(candidates) >= limit:
                        return candidates
                if mailbox_scan.unreadable_count == unreadable:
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


def _special_file_candidate(path: Path, suffix: str, info: os.stat_result, origin: str) -> DocumentCandidate:
    """A listed name of a document that is no regular file; its content is not read."""
    if stat_mode.S_ISFIFO(info.st_mode):
        kind = "이름 있는 파이프(FIFO)"
    elif stat_mode.S_ISSOCK(info.st_mode):
        kind = "소켓"
    elif stat_mode.S_ISCHR(info.st_mode) or stat_mode.S_ISBLK(info.st_mode):
        kind = "장치 파일"
    else:
        kind = f"특수 파일(mode {stat_mode.filemode(info.st_mode)})"
    return DocumentCandidate(
        path=str(path),
        kind=suffix.lstrip("."),
        size=info.st_size,
        modified_at=dt.datetime.fromtimestamp(info.st_mtime, tz=dt.timezone.utc).isoformat(),
        modified_at_origin=origin,
        text_status="no-text",
        text_reason=f"일반 파일이 아니라 내용을 읽지 않음: {kind}",
    )


def _member_candidates(
    member: DocumentCandidate, archives: ContainerDocuments, mailbox_scan: MailboxScan
) -> Iterator[DocumentCandidate]:
    """The items of a mailbox inside a ZIP file; the member itself when it is another document or cannot be read."""
    if f".{member.kind}" in MAILBOX_SUFFIXES and member.size:
        unreadable = mailbox_scan.unreadable_count
        yield from mailbox_scan.candidates(member.path, archives.mailboxes)
        if mailbox_scan.unreadable_count == unreadable:
            return
    yield member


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


CandidateText = tuple[DocumentText, str, dict[str, object] | None]


def _extract_candidate_text(candidate: DocumentCandidate, archives: ContainerDocuments) -> CandidateText:
    """``(text and status, exception text, skipped-document record)``; the last two are empty for a readable document."""
    try:
        path = Path(candidate.path)
        if candidate.text_status == "no-text":
            return DocumentText("", status=candidate.text_status, reason=candidate.text_reason), "", None
        if candidate.text_status == "error":
            raise collection_index.ChangedDuringCollectionError(path)
        return extract_document_text(candidate.path, candidate.kind, archives=archives, zip_index=getattr(candidate, "zip_index", None)), "", None
    except TextExtractionTooLarge as exc:
        return (
            DocumentText("", status="too-large", reason=f"{exc}"),
            f"{type(exc).__name__}: {exc}",
            document_extraction_error(candidate, "input-too-large", exc, recoverable=True),
        )
    except DOCUMENT_READ_ERRORS as exc:
        reason = ("changed-during-collection" if isinstance(exc, collection_index.ChangedDuringCollectionError)
                  else "text-extraction-failed")
        return (
            DocumentText("", status="error", reason=failed_read_reason(candidate.path, exc)),
            f"{type(exc).__name__}: {exc}",
            document_extraction_error(candidate, reason, exc, recoverable=True),
        )


def run_docs_search(
    root: InputRoot | Path,
    keywords: Sequence[str],
    limit: int = 0,
    *,
    input_kind: str | None = None,
    rule_set: RuleSet | None = None,
    manifest: Mapping[str, object] | None = None,
    text_sink: Callable[[str, str, str], None] | None = None,
    on_progress: DocsProgress | None = None,
) -> dict[str, object]:
    """Search documents under ``root``; ``manifest`` reuses an already-built
    provider manifest (run pipeline) instead of collecting providers again.

    ``text_sink(path, text, extraction_error)`` receives every candidate's
    extracted text in candidate order (the run pipeline spools it for the
    persist step's case DB so documents are not extracted twice).
    ``on_progress(documents_done, message)`` reports the candidate walk and
    the text extraction (minutes each on a full volume).

    Texts are kept in memory only for ``rule_set`` (keyword hits, the rows the
    rules read). When the run stage is cancelled, the documents not read yet
    stay listed with ``text_status`` ``cancelled``."""
    input_root = resolve_input_root(root, kind=input_kind)
    normalized = [normalize_search_text(item) for item in keywords]
    archives, archive_scan, mailbox_scan = ContainerDocuments(), ArchiveScan(), MailboxScan()
    candidates = scan_document_candidates(
        input_root,
        limit=limit + 1 if limit > 0 else limit,
        on_progress=on_progress,
        archives=archives,
        archive_scan=archive_scan,
        mailbox_scan=mailbox_scan,
    )
    listing_cancelled = stage_cancelled()
    limited = limit > 0 and len(candidates) > limit
    if limited:
        del candidates[limit:]
    matches: list[dict[str, object]] = []
    path_counts = Counter(candidate.path for candidate in candidates)
    text_by_path: dict[str | int, str] = {}
    unread_count = 0
    extraction_errors: list[dict[str, object]] = []
    status_counts: Counter[str] = Counter()
    method_counts: Counter[str] = Counter()

    def read_file(candidate: DocumentCandidate) -> CandidateText | None:
        """The text of an ordinary file of moderate size, ``None`` once the stage is cancelled and for
        every other document, which the loop reads itself."""
        if stage_cancelled():
            return None
        if candidate.size is None or candidate.size > READ_AHEAD_MAX_BYTES or split_member_path(candidate.path) or split_item_path(candidate.path):
            return None
        return _extract_candidate_text(candidate, archives)

    for done, (candidate, read_text) in enumerate(
        read_ahead(candidates, read_file, batch_rows=1, batches_ahead=READERS)
    ):
        if read_text is None and stage_cancelled():
            candidate.text_status = TEXT_STATUS_CANCELLED
            candidate.text_reason = CANCELLED_TEXT_REASON
            status_counts[TEXT_STATUS_CANCELLED] += 1
            unread_count += 1
            if text_sink is not None:
                text_sink(candidate.path, "", f"{TEXT_STATUS_CANCELLED}: {CANCELLED_TEXT_REASON}")
            continue
        if on_progress is not None:
            on_progress(done, CountMessage("문서 텍스트 추출 중 ·", done, len(candidates)))
        result, extraction_error, error_record = read_text or _extract_candidate_text(candidate, archives)
        if error_record is not None:
            extraction_errors.append(error_record)
            mailbox_scan.unread_item_count += split_item_path(candidate.path) is not None
        text = result.text
        candidate.text_status = result.status
        candidate.extraction_method = result.method
        candidate.text_length = len(text)
        candidate.encrypted = result.encrypted
        candidate.text_reason = result.reason
        candidate.text_warnings = result.warnings
        candidate.attachments = result.attachments
        candidate.title, candidate.item_kind = result.title, result.item_kind
        if candidate.size is None:
            candidate.size = result.item_size
        # WHY: A listing can use delivery time in place of the message modification timestamp.
        if result.item_modified_at or (not candidate.modified_at and result.item_delivered_at):
            candidate.modified_at = result.item_modified_at or result.item_delivered_at
            candidate.modified_at_origin = MAILBOX_ITEM_TIME_ORIGIN
        status_counts[result.status] += 1
        if result.method:
            method_counts[result.method] += 1
        if result.not_indexed and not extraction_error:
            # Not an exception, but the document was not (fully) indexed: say so.
            extraction_error = result.not_indexed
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
                title=candidate.title,
                item_kind=candidate.item_kind,
            ).to_dict()
        )
        if path_counts[candidate.path] > 1:
            matches[-1]["candidate_index"] = done
        if rule_set is not None:
            text_by_path[done if "candidate_index" in matches[-1] else candidate.path] = text
    archives.close()
    if on_progress is not None and not unread_count:
        on_progress(len(candidates), f"문서 텍스트 추출 중 · {len(candidates):,}/{len(candidates):,}개")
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
            "attachments": build_attachment_summary(candidates),
            **({"archives": archive_scan.summary()} if archive_scan.archive_count else {}),
            **({"mailboxes": mailbox_scan.summary()} if mailbox_scan.mailbox_count else {}),
        },
        "manifest": build_manifest_summary(
            manifest if manifest is not None else build_manifest(input_root, normalized)
        ),
        "candidates": [item.to_dict() for item in candidates],
        "results": matches,
    }
    if extraction_errors:
        payload["summary"]["extraction_error_count"] = len(extraction_errors)
        payload["summary"]["skipped_document_count"] = len(extraction_errors)
        payload["extraction_errors"] = extraction_errors
        if not_opened := sum(row.get("read_reason") in UNREAD_REASONS for row in extraction_errors):
            payload["summary"]["not_opened_count"] = not_opened
    if unread_count:
        payload["summary"]["unread_document_count"] = unread_count
    if listing_cancelled or limited:
        payload["summary"].update(
            candidate_listing_complete=False,
            candidate_listing_reason="cancelled" if listing_cancelled else "limit",
            listing_contract="candidates lists a subset of documents; matched=true rows are the keyword hits (results)",
        )
    if limited:
        payload["summary"]["candidate_limit"] = limit
    if rule_set is not None:
        annotate_docs_payload(payload, rule_set, text_by_path=text_by_path)
    return payload


def build_attachment_summary(candidates: Sequence[DocumentCandidate]) -> dict[str, object]:
    """How many mail attachments were found, had text to index, and why the others had none."""
    statuses = Counter(str(entry["status"]) for item in candidates for entry in item.attachments)
    indexed = statuses.pop("ok", 0)
    return {
        "count": indexed + statuses.total(),
        "indexed_count": indexed,
        "not_indexed_status_counts": dict(sorted(statuses.items())),
    }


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
        "read_reason": classify_collector_error(exc),
        "message": str(exc),
        "recoverable": recoverable,
        "effect": "document-skipped-search-continues",
    }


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
