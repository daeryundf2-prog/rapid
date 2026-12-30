"""How the documents of the evidence begin, for the tiles of the thumbnail view."""

from __future__ import annotations

import io
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response

from ...core.document_look import TOOK_TOO_LONG, document_look, stored_picture
from ...core.image_thumbnail import ThumbnailError, jpeg_thumbnail
from ...core.jobs import RunJobStore
from .client_watch import watch_client
from .evidence_response import EvidencePath
from .helpers import resolve_allowed_source_file
from .thumbnail import THUMBNAIL_DEFAULT_SIZE, THUMBNAIL_MAX_SIZE, source_identity

_KEPT = 512
# WHY: evidence: one document of 30 MB can take ten times that while it is read, and a page of tiles asks for many at once.
_READING = threading.BoundedSemaphore(2)

Key = tuple[str, str, int, int]


class _Looks:
    """The latest answers of one app. A file that changed has another identity, so an old answer is never given for it."""

    def __init__(self) -> None:
        self._kept: OrderedDict[Key, dict[str, object]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, path: Path, rows: int, columns: int) -> dict[str, object]:
        key = (str(path), source_identity(path), rows, columns)
        with self._lock:
            if (known := self._kept.get(key)) is not None:
                self._kept.move_to_end(key)
                return known
        with _READING:
            look = document_look(path, rows=rows, columns=columns)
        look["size"] = path.stat().st_size
        if look["reason"] == TOOK_TOO_LONG:
            return look
        with self._lock:
            self._kept[key] = look
            while len(self._kept) > _KEPT:
                self._kept.popitem(last=False)
        return look


def build_document_look_router(store: RunJobStore) -> APIRouter:
    router = APIRouter()
    looks = _Looks()

    def source(run_id: str, path: str) -> Path:
        found = resolve_allowed_source_file(store, run_id, path)
        if not found.is_file():
            raise HTTPException(status_code=404, detail="원본 파일을 읽지 못했습니다")
        return found

    @router.get("/api/runs/{run_id}/source-document-look", dependencies=[Depends(watch_client)])
    def source_document_look(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        rows: int = Query(12, ge=1, le=200),
        columns: int = Query(6, ge=1, le=40),
    ) -> dict[str, object]:
        """The first sheet as cells, the first page or slide as lines, or why neither; see :func:`document_look`."""
        try:
            return looks.get(source(run_id, path), rows, columns)
        except OSError as exc:
            raise HTTPException(status_code=404, detail="원본 파일을 읽지 못했습니다") from exc

    @router.get("/api/runs/{run_id}/source-document-picture")
    def source_document_picture(
        run_id: str,
        path: Annotated[EvidencePath, Query(min_length=1)],
        size: int = Query(THUMBNAIL_DEFAULT_SIZE, ge=16, le=THUMBNAIL_MAX_SIZE),
    ) -> Response:
        """A JPEG of the picture of its first page that the document has stored."""
        file = source(run_id, path)
        try:
            # WHY: evidence: a picture of a document whose text holds a secret shows it as well; its look has none then.
            look = looks.get(file, 1, 1)
            with _READING:
                data = stored_picture(file, str(look["kind"])) if look.get("picture") else None
            if data is None:
                raise HTTPException(status_code=404, detail="문서에 저장된 미리 보기가 없습니다")
            return Response(content=jpeg_thumbnail(io.BytesIO(data), size), media_type="image/jpeg", headers={"Cache-Control": "private, no-cache"})
        except ImportError as exc:
            raise HTTPException(status_code=503, detail="썸네일 꺼짐(Pillow 없음)") from exc
        except (ThumbnailError, OSError) as exc:
            raise HTTPException(status_code=415, detail="저장된 미리 보기를 읽지 못했습니다") from exc

    return router
