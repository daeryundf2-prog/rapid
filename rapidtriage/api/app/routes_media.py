"""Run source-file preview and viewer API routes."""

from __future__ import annotations

import logging
import mimetypes
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import (
    FileResponse,
    Response,
)

from ...artifacts._shared import open_zone_labels
from ...core.archive_entry import ArchiveEntry, ArchiveEntryError, list_archive_entries
from ...core.case_db.helpers import normalize_path_for_db
from ...core.case_db.run_locator import canonical_run_case
from ...core.evidence_text import plain_text
from ...core.extraction_failures import extraction_stage_for_root, is_extracted_copy
from ...core.extraction_failures.existing_listing import folder_times
from ...core.jobs import RunJobStore
from ...core.local_paths import path_within
from ...core.moved_run import evidence_locator
from ...core.pst.errors import PstError
from ...core.recycled_folder import (
    RecycledFolderUnclear,
    content_state,
    recycled_folder,
)
from ...core.sqlite_wal import SqliteWalPreviewError, build_sqlite_wal_preview
from .analyses import AnalysisRowRef, analysis_row_ref
from .archive_entries import (
    archive_entry_response,
    entry_in_memory,
    resolve_allowed_source_target,
    resolve_mailbox_item,
)
from .case_workspace import run_output_write_problem
from .client_watch import watch_client
from .constants import (
    HEX_RANGE_EXPORT_MAX_BYTES,
    IMAGE_GALLERY_DEFAULT_LIMIT,
    IMAGE_GALLERY_MAX_ITEMS,
    SOURCE_OCR_QUEUE_DEFAULT_MAX_ITEMS,
    SOURCE_TEXT_MAX_BYTES,
    SQLITE_TABLE_PAGE_MAX_ROWS,
)
from .email import (
    build_email_attachment_package,
)
from .email.attachment_file import (
    attachment_file_response,
    file_attachment,
    mailbox_attachment,
)
from .embedded_picture import MAX_BYTES as EMBEDDED_PICTURE_MAX_BYTES
from .embedded_picture import MAX_SIZE as EMBEDDED_PICTURE_MAX_SIZE
from .embedded_picture import embedded_picture_response
from .evidence_response import EvidencePath
from .helpers import (
    allowed_source_roots,
    get_job,
    is_image_preview_candidate,
    is_relative_to,
    is_sqlite_candidate,
    is_video_preview_candidate,
    resolve_allowed_source_file,
    run_output_dir_or_none,
    viewer_scratch,
)
from .hex import (
    build_hex_range_citation_package,
)
from .image import (
    build_image_gallery_page,
    build_source_ocr_queue,
    build_source_ocr_translation_package,
)
from .mailbox_items import (
    MailboxItemFile,
    citable_attachment,
    describe_mailbox_item,
    is_msg_file,
    msg_item_file,
)
from .media import (
    build_media_cue_package,
)
from .media_transcript import register_transcript_routes
from .runops import (
    build_archived_source_api_preview,
    build_directory_metadata,
    build_directory_preview,
    build_source_metadata,
    build_source_preview,
    build_source_text,
)
from .sqlite import (
    build_sqlite_table_page,
)
from .thumbnail import (
    THUMBNAIL_DEFAULT_SIZE,
    THUMBNAIL_MAX_SIZE,
    cached_thumbnail,
    etag_matches,
    render_thumbnail_jpeg,
    render_video_poster_jpeg,
    source_identity,
    thumbnail_etag,
)

# WHY: the thumbnail is derived from evidence bytes that can be replaced in place; the browser must
# revalidate against the source-identity ETag rather than keep a stale preview for a day.
THUMBNAIL_CACHE_CONTROL = "private, no-cache"
# WHY: evidence bytes reach the console's origin; only types it renders passively keep their guessed type.
SOURCE_FILE_PASSIVE_TYPES = frozenset({"application/pdf", "text/plain"})
# WHY: on Windows mimetypes also reads the registry, where an evidence suffix such as .mjs can map to
# text/plain; plain text is trusted only for these suffixes.
SOURCE_FILE_PLAIN_TEXT_SUFFIXES = frozenset({".txt", ".text", ".log"})


LOGGER = logging.getLogger(__name__)


def source_file_media_type(name: str) -> str:
    """Type ``/source-file`` sends: the guessed image/audio/video/PDF/plain-text type, else a download.

    Script-capable evidence (``.js``, ``.html``, XML, CSS ...) is never labelled as such, so the server
    never hands a browser active content (the response is also ``nosniff`` and an attachment). SVG keeps
    ``image/svg+xml``: the console renders it only as a ``data:`` URL in ``<img>``, where it runs no script.
    """
    guessed = (mimetypes.guess_type(name)[0] or "").lower()
    if guessed == "text/plain" and Path(name).suffix.lower() not in SOURCE_FILE_PLAIN_TEXT_SUFFIXES:
        return "application/octet-stream"
    if guessed.startswith(("image/", "audio/", "video/")) or guessed in SOURCE_FILE_PASSIVE_TYPES:
        return guessed
    return "application/octet-stream"


def stored_ocr_sidecar(store: RunJobStore, run_id: str, source_path: Path) -> dict[str, object] | None:
    """The newest ``ocr-batch`` analysis result for ``source_path`` as an OCR sidecar, or ``None``."""
    from .analysis_kinds import find_ocr_result

    summary = get_job(store, run_id).summary or {}
    output_value = summary.get("output_dir")
    if not isinstance(output_value, str) or not output_value:
        return None
    found = find_ocr_result(Path(output_value).expanduser().resolve(), source_path)
    if found is None or found.get("status") == "failed":
        return None
    return {
        "text": str(found.get("text") or ""),
        "text_length": found.get("text_length"),
        "language_hint": found.get("language"),
        "confidence": found.get("confidence"),
        "status": found.get("status"),
        "source": "analysis",
        "analysis_id": found.get("analysis_id"),
        "source_path": str(found.get("source_path") or ""),
    }


def thumbnail_response(
    store: RunJobStore, run_id: str, path: str, row_ref: AnalysisRowRef, size: int, if_none_match: str | None
) -> Response:
    """The JPEG preview of an image or video (304 when the client already has it)."""
    source_path = resolve_allowed_source_target(store, run_id, path, **row_ref)
    # A video gets a poster frame, so the 썸네일 격자 can show films next to photographs.
    is_video = is_video_preview_candidate(Path(source_path.name))
    if not is_video and not is_image_preview_candidate(Path(source_path.name)):
        raise HTTPException(status_code=415, detail="source file is not a supported image or video")
    render = render_video_poster_jpeg if is_video else render_thumbnail_jpeg
    try:
        identity = source_identity(source_path)
    except OSError as exc:
        raise HTTPException(status_code=404, detail="source file is not readable") from exc
    etag = thumbnail_etag(source_path, identity, size)
    headers = {"Cache-Control": THUMBNAIL_CACHE_CONTROL, "ETag": etag}
    if etag_matches(if_none_match, etag):
        return Response(status_code=304, headers=headers)
    if isinstance(source_path, ArchiveEntry):
        # Rendered from the member's bytes each time: nothing derived from it is written to disk.
        return Response(content=render(source_path, size), media_type="image/jpeg", headers=headers)
    summary = get_job(store, run_id).summary or {}
    output_value = summary.get("output_dir")
    output_dir = Path(output_value) if isinstance(output_value, str) and output_value else None
    if output_dir is not None and run_output_write_problem(output_dir) is not None:
        output_dir = None  # outside the output roots / in evidence: render in memory, cache nothing
    cache_path, data = cached_thumbnail(source_path, size, output_dir, render, identity=identity)
    if cache_path is not None:
        return FileResponse(cache_path, media_type="image/jpeg", headers=headers)
    return Response(content=data or b"", media_type="image/jpeg", headers=headers)


def source_preview(store: RunJobStore, run_id: str, path: str, row_ref: AnalysisRowRef) -> dict[str, object]:
    """Preview of a file, folder or archive member, with stored OCR text when the image has none."""
    if "::" in path:
        entry = resolve_allowed_source_target(store, run_id, path, **row_ref)
        if isinstance(entry, ArchiveEntry):
            return build_archived_source_api_preview(run_id, entry.archive_path, entry.entry_name)
        if isinstance(entry, MailboxItemFile):
            return describe_mailbox_item(build_source_preview(run_id, entry), entry)
    source_path = resolve_allowed_source_file(store, run_id, path, allow_directory=True, **row_ref)
    if source_path.is_dir():
        return build_directory_preview(run_id, source_path)
    with viewer_scratch(store, run_id):
        payload = build_source_preview(run_id, source_path)
    image = payload.get("image")
    sidecar = (image.get("ocr_sidecar") or {}) if isinstance(image, dict) else {}
    if isinstance(image, dict) and (not sidecar.get("text") or sidecar.get("match") == "stem"):
        stored = stored_ocr_sidecar(store, run_id, source_path)
        if stored is not None:
            # Reuse the OCR-batch result of this exact file instead of re-running OCR;
            # it also outranks a text file that only shares the image's stem.
            image["ocr_sidecar"] = stored
    return payload


def _image_source(store: RunJobStore, run_id: str, path: str, row_ref: AnalysisRowRef) -> Path:
    source_path = resolve_allowed_source_file(store, run_id, path, **row_ref)
    if not is_image_preview_candidate(source_path):
        raise HTTPException(status_code=400, detail="source file is not a supported image preview")
    return source_path


def _sqlite_source(store: RunJobStore, run_id: str, path: str, row_ref: AnalysisRowRef) -> Path:
    source_path = resolve_allowed_source_file(store, run_id, path, **row_ref)
    if not is_sqlite_candidate(source_path):
        raise HTTPException(status_code=400, detail="source file is not a supported SQLite database")
    return source_path


def _register_content_routes(router: APIRouter, store: RunJobStore) -> None:
    """The source file itself, its thumbnail, preview, text, bytes and archive listing."""

    @router.get("/api/runs/{run_id}/source-file")
    def download_source_file(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        range_header: str | None = Header(default=None, alias="Range"),
    ) -> Response:
        """The original's bytes as a download; an `archive.zip::entry` path streams that member, ranges included,
        and a `mail.pst::folder/0x200024` path gives the item as a mail rebuilt from its properties."""
        source = resolve_allowed_source_target(store, run_id, path, **row_ref)
        if isinstance(source, ArchiveEntry):
            response = archive_entry_response(source, range_header)
            if source_file_media_type(source.name) == "application/octet-stream":
                response.headers["content-type"] = "application/octet-stream"
            return response
        if isinstance(source, MailboxItemFile):
            disposition = f"attachment; filename*=UTF-8''{quote(plain_text(source.name))}"
            return Response(content=source.data, media_type="message/rfc822", headers={"Content-Disposition": disposition})
        return FileResponse(source, filename=plain_text(source.name), media_type=source_file_media_type(source.name))


    @router.get("/api/runs/{run_id}/source-thumbnail")
    def source_thumbnail(
        request: Request,
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        size: int = Query(THUMBNAIL_DEFAULT_SIZE, ge=16, le=THUMBNAIL_MAX_SIZE),
    ) -> Response:
        return thumbnail_response(store, run_id, path, row_ref, size, request.headers.get("if-none-match"))


    @router.get("/api/runs/{run_id}/source-embedded-picture")
    def source_embedded_picture(
        request: Request,
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        offset: int = Query(..., ge=0, lt=2**63),
        length: int = Query(..., ge=1, le=EMBEDDED_PICTURE_MAX_BYTES),
        sha256: str = Query(..., pattern="^[0-9a-fA-F]{64}$"),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        size: int = Query(THUMBNAIL_DEFAULT_SIZE, ge=16, le=EMBEDDED_PICTURE_MAX_SIZE),
    ) -> Response:
        """A JPEG of a picture inside another file, by its place and hash there."""
        source = resolve_allowed_source_target(store, run_id, path, **row_ref)
        return embedded_picture_response(
            source, offset=offset, length=length, sha256=sha256, size=size, if_none_match=request.headers.get("if-none-match")
        )


    @router.get("/api/runs/{run_id}/source-preview")
    def preview_source_file(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
    ) -> dict[str, object]:
        return source_preview(store, run_id, path, row_ref)


    @router.get("/api/runs/{run_id}/source-text")
    def source_text(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        max_bytes: int = Query(SOURCE_TEXT_MAX_BYTES, ge=1, le=SOURCE_TEXT_MAX_BYTES),
    ) -> dict[str, object]:
        """The start of a file as redacted text: the console's text views read this, never source-file."""
        source_path = resolve_allowed_source_target(store, run_id, path, **row_ref)
        return build_source_text(source_path, max_bytes=max_bytes)


    @router.get("/api/runs/{run_id}/source-hex-range")
    def source_hex_range(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        offset: int = Query(0, ge=0),
        length: int = Query(256, ge=1, le=HEX_RANGE_EXPORT_MAX_BYTES),
        include_hashes: bool = False,
    ) -> dict[str, object]:
        source_path = resolve_allowed_source_target(store, run_id, path, **row_ref)
        return build_hex_range_citation_package(
            run_id=run_id,
            source_path=source_path,
            offset=offset,
            length=length,
            include_source_hashes=include_hashes,
        )


    @router.get("/api/runs/{run_id}/source-archive-entries")
    def source_archive_entries(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        offset: int = Query(0, ge=0),
        limit: int = Query(200, ge=1, le=1000),
        name_contains: str = Query("", max_length=260),
        kind: str = Query("", max_length=16),
    ) -> dict[str, object]:
        """A page of a ZIP's members (name, kind, sizes, time, encryption) from its central directory.

        ``name_contains`` and ``kind`` filter the whole directory before the page is cut, so a name
        in a 10,000-member archive is found without paging; ``kind_counts`` always counts the whole
        archive so the examiner sees what is inside before filtering.
        """
        if "::" in path:
            raise HTTPException(status_code=422, detail="압축 파일 안의 압축 파일은 목록을 열지 않습니다(한 단계까지만 엽니다)")
        archive_path = resolve_allowed_source_file(store, run_id, path, **row_ref)
        try:
            return list_archive_entries(
                archive_path, offset=offset, limit=limit, name_contains=name_contains, kind=kind
            )
        except ArchiveEntryError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc


def _register_recycle_routes(router: APIRouter, store: RunJobStore) -> None:
    """The files of a recycled folder."""

    @router.get("/api/runs/{run_id}/source-recycled-folder", dependencies=[Depends(watch_client)])
    def source_recycled_folder(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        offset: int = Query(0, ge=0),
        limit: int = Query(100, ge=1, le=500),
    ) -> dict[str, object]:
        """A page of the files that were in the folder the ``$I`` record ``path`` is of, by their path below it."""
        index = resolve_allowed_source_file(store, run_id, path)
        try:
            found = recycled_folder(index)
        except RecycledFolderUnclear as exc:
            raise HTTPException(status_code=409, detail="이름이 같은 삭제 폴더가 여럿이라 어느 폴더의 파일인지 정할 수 없습니다") from exc
        job = get_job(store, run_id)
        roots = allowed_source_roots(job.summary or {}, job=job)
        # WHY: evidence: the deletion log is of the whole volume, and a run can be of one folder of it.
        files = [(name, file) for name, file in found.files if any(is_relative_to(file, root) for root in roots)]
        return {
            "files": [{"name": name, "path": str(file), "size": _size_of(file), "content": content_state(file)} for name, file in files[offset : offset + limit]],
            "total": len(files),
            "recovered": found.recovered,
            "skipped": found.skipped,
        }


def _size_of(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except OSError:
        return None


def _register_sqlite_routes(router: APIRouter, store: RunJobStore) -> None:
    """SQLite tables and write-ahead-log rows."""

    @router.get("/api/runs/{run_id}/source-sqlite-table")
    def source_sqlite_table(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        table: str = Query(..., min_length=1),
        offset: int = Query(0, ge=0),
        limit: int = Query(100, ge=1, le=SQLITE_TABLE_PAGE_MAX_ROWS),
        where_column: str | None = Query(default=None, min_length=1),
        where_contains: str | None = Query(default=None, min_length=1),
        order_by: str | None = Query(default=None, min_length=1),
        descending: bool = False,
    ) -> dict[str, object]:
        source_path = _sqlite_source(store, run_id, path, row_ref)
        with viewer_scratch(store, run_id):
            return build_sqlite_table_page(
                run_id=run_id,
                source_path=source_path,
                table=table,
                offset=offset,
                limit=limit,
                where_column=where_column,
                where_contains=where_contains,
                order_by=order_by,
                descending=descending,
            )


    @router.get("/api/runs/{run_id}/source-sqlite-wal-preview")
    def source_sqlite_wal_preview(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        max_frames: int = Query(20, ge=1, le=100),
    ) -> dict[str, object]:
        source_path = _sqlite_source(store, run_id, path, row_ref)
        try:
            payload = build_sqlite_wal_preview(database_path=source_path, output_dir=None, max_frames=max_frames)
        except (SqliteWalPreviewError, OSError, sqlite3.DatabaseError) as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        payload["api_profile"] = {
            "profile_version": "source-sqlite-wal-preview-api-v1",
            "gui_binding": "sqlite-sidecar-preview",
            "source_path": str(source_path),
            "max_frames": max_frames,
            "reportability_warning": (
                "WAL preview rows are recovery leads; validate with a trusted SQLite recovery tool before reporting."
            ),
        }
        return payload


def _attachment_download(
    store: RunJobStore, run_id: str, path: str, row_ref: AnalysisRowRef, message_index: int, attachment_index: int, within: list[int]
) -> Response:
    item = resolve_mailbox_item(store, run_id, path, **row_ref)
    if item is not None:
        found = mailbox_attachment(*item, attachment_index, within)
    else:
        source = resolve_allowed_source_target(store, run_id, path, **row_ref)
        found = file_attachment(source, message_index, attachment_index, within)
    return attachment_file_response(
        found,
        job=get_job(store, run_id),
        run_id=run_id,
        path=path,
        message_index=message_index,
        attachment_index=attachment_index,
        within=within,
    )


def _register_media_routes(router: APIRouter, store: RunJobStore) -> None:
    """Email attachments, image galleries and media cues."""

    @router.get("/api/runs/{run_id}/source-email-attachment")
    def source_email_attachment(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        message_index: int = Query(1, ge=1),
        attachment_index: int = Query(1, ge=1),
        include_content: bool = False,
        download: bool = False,
        within: list[int] = Query(default=[]),
    ) -> Any:
        """The attachment's citation package; ``download=1``: its whole bytes as a file.

        ``within`` (download only) names an attachment of an attached mail: the attachment numbers that lead to that
        mail, outermost first, as in ``enclosed_attachments`` of the preview.

        A download carries the SHA-256 of the bytes in ``X-RapidTriage-SHA256`` and is recorded as an
        ``audit_event`` of the run's case (``X-RapidTriage-Recorded``: ``yes`` or ``no``)."""
        if download:
            return _attachment_download(store, run_id, path, row_ref, message_index, attachment_index, within)
        if within:
            raise HTTPException(status_code=400, detail="첨부된 메일 안의 첨부는 저장(download=1)만 지원합니다")
        source_path = resolve_allowed_source_target(store, run_id, path, **row_ref)
        stored: dict[str, object] | None = None
        suffix = source_path.suffix.lower()
        if is_msg_file(source_path):
            try:
                source_path, suffix = msg_item_file(source_path), ".eml"
            except (PstError, OSError) as exc:
                raise HTTPException(status_code=422, detail=f"MSG 파일을 읽지 못했습니다: {exc}") from exc
        elif isinstance(source_path, ArchiveEntry):
            source_path = entry_in_memory(source_path)
        if isinstance(source_path, MailboxItemFile):
            stored = citable_attachment(source_path, attachment_index)
        if suffix not in {".eml", ".mbox"}:
            raise HTTPException(status_code=400, detail="source file is not a supported EML/MBOX/MSG email preview")
        return build_email_attachment_package(
            run_id=run_id,
            source_path=source_path,
            suffix=suffix,
            message_index=message_index,
            attachment_index=attachment_index,
            include_content=include_content,
            stored=stored,
        )


    @router.get("/api/runs/{run_id}/source-image-gallery")
    def source_image_gallery(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        offset: int = Query(0, ge=0),
        limit: int = Query(IMAGE_GALLERY_DEFAULT_LIMIT, ge=1, le=IMAGE_GALLERY_MAX_ITEMS),
        similarity_bucket: str | None = Query(default=None, min_length=1),
    ) -> dict[str, object]:
        source_path = _image_source(store, run_id, path, row_ref)
        return build_image_gallery_page(
            run_id=run_id,
            anchor_path=source_path,
            offset=offset,
            limit=limit,
            similarity_bucket=similarity_bucket,
        )


    @router.get("/api/runs/{run_id}/source-media-cue")
    def source_media_cue(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        sidecar_index: int = Query(1, ge=1),
        cue_index: int = Query(1, ge=1),
        include_source_hashes: bool = False,
    ) -> dict[str, object]:
        source_path = resolve_allowed_source_file(store, run_id, path, **row_ref)
        mime_type = mimetypes.guess_type(source_path.name)[0] or ""
        if not mime_type.startswith(("audio/", "video/")):
            raise HTTPException(status_code=400, detail="source file is not a supported audio/video preview")
        return build_media_cue_package(
            run_id=run_id,
            source_path=source_path,
            sidecar_index=sidecar_index,
            cue_index=cue_index,
            include_source_hashes=include_source_hashes,
        )


def _register_ocr_routes(router: APIRouter, store: RunJobStore) -> None:
    """OCR queue and translation."""

    @router.get("/api/runs/{run_id}/source-ocr-queue")
    def source_ocr_queue(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        max_items: int = Query(SOURCE_OCR_QUEUE_DEFAULT_MAX_ITEMS, ge=1, le=1000),
        retry_failures: bool = False,
    ) -> dict[str, object]:
        source_path = _image_source(store, run_id, path, row_ref)
        return build_source_ocr_queue(
            run_id=run_id,
            anchor_path=source_path,
            max_items=max_items,
            retry_failures=retry_failures,
        )


    @router.get("/api/runs/{run_id}/source-ocr-translation")
    def source_ocr_translation(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        include_text: bool = True,
    ) -> dict[str, object]:
        source_path = _image_source(store, run_id, path, row_ref)
        package = build_source_ocr_translation_package(
            run_id=run_id,
            source_path=source_path,
            include_text=include_text,
        )
        package["analysis_ocr"] = stored_ocr_sidecar(store, run_id, source_path)
        return package


def times_in_evidence(store: RunJobStore, run_id: str, path: Path) -> dict[str, str | None] | None:
    """Creation and modification time of a copy the run made; ``None`` when ``path`` is a file of the evidence itself.

    WHY: the file system gives a copy the time of the copying as its creation time, and a copied folder also as its
    modification time. Shown as they are, the examiner's own day looks like a time of the evidence.
    """
    summary = get_job(store, run_id).summary or {}
    output = run_output_dir_or_none(get_job(store, run_id))
    if output is None or not path_within(str(path), str(output)):
        return {"created_at": None} if is_extracted_copy(path) else None
    source = summary.get("source")
    stage = str(source.get("stage_dir") or "") if isinstance(source, dict) else ""
    here = str(Path(evidence_locator(summary)(stage)).resolve()) if stage else ""
    if not stage or not path_within(str(path), here):
        return {"created_at": None, "modified_at": None}
    if path.is_dir():
        folder = path.resolve()
        tree = next((parent for parent in folder.parents if extraction_stage_for_root(parent) is not None), None)
        times = folder_times(tree, folder) if tree is not None else (None, None)
        return dict(zip(("created_at", "modified_at"), times, strict=True))
    recorded = _recorded_times(store, run_id, str(Path(stage) / path.resolve().relative_to(here)))
    if recorded is not None:
        return recorded
    # WHY: the extraction sets the modification time of a file to the one the evidence gives; only the creation time is its own.
    return {"created_at": None}


def _recorded_times(store: RunJobStore, run_id: str, recorded_path: str) -> dict[str, str | None] | None:
    database, case_id = canonical_run_case(get_job(store, run_id).summary, run_id)
    if not database.is_file():
        return None
    try:
        with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)) as connection:
            row = connection.execute(
                "SELECT created_at, modified_at FROM file_record WHERE case_id = ? AND normalized_path = ? ORDER BY id LIMIT 1",
                (case_id, normalize_path_for_db(recorded_path)),
            ).fetchone()
    except sqlite3.Error as exc:
        LOGGER.warning("times of an extracted file not read from %s: %s", database, exc)
        return None
    if row is None:
        return None
    times = {"created_at": row[0], "modified_at": row[1]}
    # WHY: evidence: the case database keeps a FAT time as the wall clock the volume holds, without an offset.
    return {**times, **open_zone_labels(times, times)}


def _register_metadata_routes(router: APIRouter, store: RunJobStore) -> None:
    """File and folder metadata."""

    @router.get("/api/runs/{run_id}/source-metadata")
    def source_metadata(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        hash: bool = False,
    ) -> dict[str, object]:
        source_path = resolve_allowed_source_file(store, run_id, path, allow_directory=True, **row_ref)
        payload = build_directory_metadata(source_path) if source_path.is_dir() else build_source_metadata(source_path, include_hashes=hash)
        payload.update(times_in_evidence(store, run_id, source_path) or {})
        return payload


def build_media_router(
    store: RunJobStore,
) -> APIRouter:
    router = APIRouter()
    _register_content_routes(router, store)
    _register_recycle_routes(router, store)
    _register_sqlite_routes(router, store)
    _register_media_routes(router, store)
    register_transcript_routes(router, store)
    _register_ocr_routes(router, store)
    _register_metadata_routes(router, store)
    return router
