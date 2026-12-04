"""Run source-file preview and viewer API routes."""

from __future__ import annotations

import mimetypes
import sqlite3
from pathlib import Path

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from fastapi.responses import (
    FileResponse,
    Response,
)

from ...core.archive_entry import ArchiveEntry, ArchiveEntryError, list_archive_entries
from ...core.jobs import RunJobStore
from ...core.sqlite_wal import SqliteWalPreviewError, build_sqlite_wal_preview
from .analyses import AnalysisRowRef, analysis_row_ref
from .archive_entries import archive_entry_response, resolve_allowed_source_target
from .case_workspace import run_output_write_problem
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
from .helpers import (
    get_job,
    is_image_preview_candidate,
    is_sqlite_candidate,
    is_video_preview_candidate,
    resolve_allowed_source_file,
)
from .hex import (
    build_hex_range_citation_package,
)
from .image import (
    build_image_gallery_page,
    build_source_ocr_queue,
    build_source_ocr_translation_package,
)
from .indexed_document import indexed_document_path, indexed_document_query
from .media import (
    build_media_cue_package,
)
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
    render_thumbnail_jpeg,
    render_video_poster_jpeg,
)

THUMBNAIL_CACHE_CONTROL = "private, max-age=86400"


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


def build_media_router(
    store: RunJobStore,
) -> APIRouter:
    router = APIRouter()

    def document_source(
        run_id: str,
        search_build: str | None = Query(default=None, pattern=r"^[0-9a-f]{16}$"),
        locator: str | None = Query(default=None, max_length=32),
    ) -> Path | None:
        if search_build is None:
            return None
        return indexed_document_path(store, run_id, search_build, locator)

    def plain_source_path(path: str | None) -> str:
        if path is None:
            raise HTTPException(status_code=422, detail="원본 경로가 필요합니다.")
        return path

    @router.get("/api/runs/{run_id}/source-file")
    def download_source_file(
        run_id: str,
        path: str | None = Query(default=None, min_length=1),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        document: Path | None = Depends(document_source),
        range_header: str | None = Header(default=None, alias="Range"),
    ) -> Response:
        """The original's bytes; an `archive.zip::entry` path streams that member, ranges included."""
        source = document or resolve_allowed_source_target(store, run_id, plain_source_path(path), **row_ref)
        if isinstance(source, ArchiveEntry):
            return archive_entry_response(source, range_header)
        return FileResponse(source, filename=source.name)


    @router.get("/api/runs/{run_id}/source-thumbnail")
    def source_thumbnail(
        run_id: str,
        path: str = Query(..., min_length=1),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        size: int = Query(THUMBNAIL_DEFAULT_SIZE, ge=16, le=THUMBNAIL_MAX_SIZE),
    ) -> Response:
        source_path = resolve_allowed_source_target(store, run_id, path, **row_ref)
        # A video gets a poster frame, so the 썸네일 격자 can show films next to photographs.
        is_video = is_video_preview_candidate(Path(source_path.name))
        if not is_video and not is_image_preview_candidate(Path(source_path.name)):
            raise HTTPException(status_code=415, detail="source file is not a supported image or video")
        render = render_video_poster_jpeg if is_video else render_thumbnail_jpeg
        headers = {"Cache-Control": THUMBNAIL_CACHE_CONTROL}
        if isinstance(source_path, ArchiveEntry):
            # Rendered from the member's bytes each time: nothing derived from it is written to disk.
            return Response(content=render(source_path, size), media_type="image/jpeg", headers=headers)
        summary = get_job(store, run_id).summary or {}
        output_value = summary.get("output_dir")
        output_dir = Path(output_value) if isinstance(output_value, str) and output_value else None
        if output_dir is not None and run_output_write_problem(output_dir) is not None:
            output_dir = None  # outside the output roots / in evidence: render in memory, cache nothing
        cache_path, data = cached_thumbnail(source_path, size, output_dir, render)
        if cache_path is not None:
            return FileResponse(cache_path, media_type="image/jpeg", headers=headers)
        return Response(content=data or b"", media_type="image/jpeg", headers=headers)


    @router.get("/api/runs/{run_id}/source-preview")
    def preview_source_file(
        run_id: str,
        path: str | None = Query(default=None, min_length=1),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        search_build: str | None = Query(default=None),
        locator: str | None = Query(default=None),
        document: Path | None = Depends(document_source),
    ) -> dict[str, object]:
        if document is not None:
            source_path = document
        else:
            raw = plain_source_path(path)
            if "::" in raw:
                entry = resolve_allowed_source_target(store, run_id, raw, **row_ref)
                if isinstance(entry, ArchiveEntry):
                    return build_archived_source_api_preview(run_id, entry.archive_path, entry.entry_name)
            source_path = resolve_allowed_source_file(store, run_id, raw, allow_directory=True, **row_ref)
        if source_path.is_dir():
            return build_directory_preview(run_id, source_path)
        payload = build_source_preview(run_id, source_path)
        if document is not None and search_build is not None:
            address = indexed_document_query(search_build, locator)
            payload["download_url"] = f"/api/runs/{run_id}/source-file?{address}"
            payload["metadata_url"] = f"/api/runs/{run_id}/source-metadata?{address}"
            payload["search_url"] = f"/api/runs/{run_id}/source-search?{address}"
        image = payload.get("image")
        sidecar = (image.get("ocr_sidecar") or {}) if isinstance(image, dict) else {}
        if isinstance(image, dict) and (not sidecar.get("text") or sidecar.get("match") == "stem"):
            stored = stored_ocr_sidecar(store, run_id, source_path)
            if stored is not None:
                # Reuse the OCR-batch result of this exact file instead of re-running OCR;
                # it also outranks a text file that only shares the image's stem.
                image["ocr_sidecar"] = stored
        return payload


    @router.get("/api/runs/{run_id}/source-text")
    def source_text(
        run_id: str,
        path: str | None = Query(default=None, min_length=1),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        document: Path | None = Depends(document_source),
        max_bytes: int = Query(SOURCE_TEXT_MAX_BYTES, ge=1, le=SOURCE_TEXT_MAX_BYTES),
    ) -> dict[str, object]:
        """The start of a file as redacted text: the console's text views read this, never source-file."""
        source_path = document or resolve_allowed_source_target(store, run_id, plain_source_path(path), **row_ref)
        return build_source_text(source_path, max_bytes=max_bytes)


    @router.get("/api/runs/{run_id}/source-hex-range")
    def source_hex_range(
        run_id: str,
        path: str | None = Query(default=None, min_length=1),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        document: Path | None = Depends(document_source),
        offset: int = Query(0, ge=0),
        length: int = Query(256, ge=1, le=HEX_RANGE_EXPORT_MAX_BYTES),
        include_hashes: bool = False,
    ) -> dict[str, object]:
        source_path = document or resolve_allowed_source_target(store, run_id, plain_source_path(path), **row_ref)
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
        path: str = Query(..., min_length=1),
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


    @router.get("/api/runs/{run_id}/source-sqlite-table")
    def source_sqlite_table(
        run_id: str,
        path: str = Query(..., min_length=1),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        table: str = Query(..., min_length=1),
        offset: int = Query(0, ge=0),
        limit: int = Query(100, ge=1, le=SQLITE_TABLE_PAGE_MAX_ROWS),
        where_column: str | None = Query(default=None, min_length=1),
        where_contains: str | None = Query(default=None, min_length=1),
        order_by: str | None = Query(default=None, min_length=1),
        descending: bool = False,
    ) -> dict[str, object]:
        source_path = resolve_allowed_source_file(store, run_id, path, **row_ref)
        if not is_sqlite_candidate(source_path):
            raise HTTPException(status_code=400, detail="source file is not a supported SQLite database")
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
        path: str = Query(..., min_length=1),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        max_frames: int = Query(20, ge=1, le=100),
    ) -> dict[str, object]:
        source_path = resolve_allowed_source_file(store, run_id, path, **row_ref)
        if not is_sqlite_candidate(source_path):
            raise HTTPException(status_code=400, detail="source file is not a supported SQLite database")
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


    @router.get("/api/runs/{run_id}/source-email-attachment")
    def source_email_attachment(
        run_id: str,
        path: str | None = Query(default=None, min_length=1),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        document: Path | None = Depends(document_source),
        message_index: int = Query(1, ge=1),
        attachment_index: int = Query(1, ge=1),
        include_content: bool = False,
    ) -> dict[str, object]:
        source_path = document or resolve_allowed_source_file(store, run_id, plain_source_path(path), **row_ref)
        suffix = source_path.suffix.lower()
        if suffix not in {".eml", ".mbox"}:
            raise HTTPException(status_code=400, detail="source file is not a supported EML/MBOX email preview")
        return build_email_attachment_package(
            run_id=run_id,
            source_path=source_path,
            suffix=suffix,
            message_index=message_index,
            attachment_index=attachment_index,
            include_content=include_content,
        )


    @router.get("/api/runs/{run_id}/source-image-gallery")
    def source_image_gallery(
        run_id: str,
        path: str = Query(..., min_length=1),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        offset: int = Query(0, ge=0),
        limit: int = Query(IMAGE_GALLERY_DEFAULT_LIMIT, ge=1, le=IMAGE_GALLERY_MAX_ITEMS),
        similarity_bucket: str | None = Query(default=None, min_length=1),
    ) -> dict[str, object]:
        source_path = resolve_allowed_source_file(store, run_id, path, **row_ref)
        if not is_image_preview_candidate(source_path):
            raise HTTPException(status_code=400, detail="source file is not a supported image preview")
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
        path: str = Query(..., min_length=1),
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


    @router.get("/api/runs/{run_id}/source-ocr-queue")
    def source_ocr_queue(
        run_id: str,
        path: str = Query(..., min_length=1),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        max_items: int = Query(SOURCE_OCR_QUEUE_DEFAULT_MAX_ITEMS, ge=1, le=1000),
        retry_failures: bool = False,
    ) -> dict[str, object]:
        source_path = resolve_allowed_source_file(store, run_id, path, **row_ref)
        if not is_image_preview_candidate(source_path):
            raise HTTPException(status_code=400, detail="source file is not a supported image preview")
        return build_source_ocr_queue(
            run_id=run_id,
            anchor_path=source_path,
            max_items=max_items,
            retry_failures=retry_failures,
        )


    @router.get("/api/runs/{run_id}/source-ocr-translation")
    def source_ocr_translation(
        run_id: str,
        path: str = Query(..., min_length=1),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        include_text: bool = True,
    ) -> dict[str, object]:
        source_path = resolve_allowed_source_file(store, run_id, path, **row_ref)
        if not is_image_preview_candidate(source_path):
            raise HTTPException(status_code=400, detail="source file is not a supported image preview")
        package = build_source_ocr_translation_package(
            run_id=run_id,
            source_path=source_path,
            include_text=include_text,
        )
        package["analysis_ocr"] = stored_ocr_sidecar(store, run_id, source_path)
        return package


    @router.get("/api/runs/{run_id}/source-metadata")
    def source_metadata(
        run_id: str,
        path: str | None = Query(default=None, min_length=1),
        row_ref: AnalysisRowRef = Depends(analysis_row_ref),
        document: Path | None = Depends(document_source),
        hash: bool = False,
    ) -> dict[str, object]:
        source_path = document or resolve_allowed_source_file(
            store, run_id, plain_source_path(path), allow_directory=True, **row_ref
        )
        if source_path.is_dir():
            return build_directory_metadata(source_path)
        return build_source_metadata(source_path, include_hashes=hash)

    return router
