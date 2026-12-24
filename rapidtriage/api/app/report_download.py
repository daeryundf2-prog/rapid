"""Serve a private snapshot of a case report that matches its export manifest."""

from __future__ import annotations

import errno
import hashlib
import json
import logging
import os
import shutil
import sys
import uuid
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from io import BytesIO, TextIOWrapper
from pathlib import Path
from tempfile import TemporaryDirectory, gettempdir
from typing import BinaryIO

from fastapi import HTTPException
from fastapi.responses import FileResponse
from starlette.types import Receive, Scope, Send

from ...core.approved_inputs import open_approved
from ...core.case_report import write_case_report_variant

_LOGGER = logging.getLogger(__name__)
_MANIFEST_LIMIT = 64 * 1024
_CHUNK_SIZE = 1024 * 1024
_REPORT_CONFLICT = "저장된 보고서와 해시 목록이 일치하지 않습니다. 이전 산출물을 확인하거나 보고서를 새로 생성하세요."
_REPORT_UNAVAILABLE = "보고서 파일을 읽거나 임시 저장할 수 없습니다. 서버의 파일 권한과 디스크 공간을 확인하세요."


class _ReportConflict(ValueError):
    pass


class _ReportFileResponse(FileResponse):
    def __init__(self, resources: ExitStack, snapshot: Path, *, filename: str, media_type: str, digest: str):
        super().__init__(snapshot, filename=filename, media_type=media_type, headers={"ETag": f'"{digest}"'})
        self._resources = resources
        self._staging = snapshot.parent

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            # WHY: on a byte-range error or disconnect, FileResponse may skip its background callback.
            try:
                self._resources.close()
            except OSError:
                # WHY: the verified report bytes may already be sent; name the leftover copy instead of failing the response.
                _LOGGER.warning("Could not remove report download staging %s", self._staging, exc_info=True)


@contextmanager
def _report_stage(root: Path | str | None) -> Iterator[Path]:
    if os.name == "nt":
        from ...core.windows_private_directory import mkdir_private

        parent = Path(root if root is not None else gettempdir()).resolve(strict=True)
        path = parent / f".rapid-report-{uuid.uuid4().hex}"
        mkdir_private(path)
        try:
            yield path
        finally:
            shutil.rmtree(path)
        return

    with TemporaryDirectory(dir=root, prefix=".rapid-report-") as directory:
        path = Path(directory)
        if path.stat().st_mode & 0o077:
            raise PermissionError("report staging directory is accessible by other accounts")
        yield path


def _require_private_macos_snapshot(directory: Path) -> None:
    """Reject extended ACLs that can grant access despite the directory's 0700 mode."""
    import ctypes as c

    libc = c.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    get_acl = libc.acl_get_fd_np
    get_acl.argtypes = (c.c_int, c.c_int)
    get_acl.restype = c.c_void_p
    acl_type_extended = 0x100
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        c.set_errno(0)
        acl = get_acl(fd, acl_type_extended)
        if acl:
            libc.acl_free.argtypes = (c.c_void_p,)
            libc.acl_free(acl)
            raise PermissionError("report download staging directory has an extended ACL")
        error = c.get_errno()
        if error != errno.ENOENT:
            raise OSError(error or errno.EIO, "cannot verify report download staging ACL", directory)
    finally:
        os.close(fd)


@contextmanager
def _report_source(path: Path) -> Iterator[BinaryIO]:
    try:
        with open_approved(path) as source:
            yield source
    except FileNotFoundError as exc:
        raise _ReportConflict from exc


def _manifest(path: Path) -> tuple[bytes, dict]:
    with _report_source(path) as source:
        raw = source.read(_MANIFEST_LIMIT + 1)
    if len(raw) > _MANIFEST_LIMIT:
        raise _ReportConflict
    parsed = json.loads(raw)
    if not isinstance(parsed, dict) or parsed.get("command") != "case-report.exports":
        raise _ReportConflict
    files = parsed.get("files")
    if not isinstance(files, dict):
        raise _ReportConflict
    return raw, files


def _verify(path: Path, record: object, destination: BinaryIO | None = None) -> str:
    if not isinstance(record, dict):
        raise _ReportConflict
    size, expected = record.get("size"), record.get("sha256")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0 or not isinstance(expected, str):
        raise _ReportConflict
    remaining = size
    digest = hashlib.sha256()
    with _report_source(path) as source:
        while chunk := source.read(min(_CHUNK_SIZE, remaining + 1)):
            remaining -= len(chunk)
            if remaining < 0:
                raise _ReportConflict
            digest.update(chunk)
            if destination is not None:
                destination.write(chunk)
    if remaining or digest.hexdigest() != expected:
        raise _ReportConflict
    return expected


def _restore_variant(source: Path, path: Path, variant: str, files: dict) -> None:
    # WHY: a missing variant can be restored only if it reproduces the recorded bytes;
    # reissuing the manifest on GET would change the audited generation and attribution.
    with _report_stage(path.parent) as directory:
        restored = directory / path.name
        with BytesIO() as verified_md:
            _verify(source, files.get("md"), verified_md)
            lines = verified_md.getvalue()
            windows_lines = 0 < lines.count(b"\n") == lines.count(b"\r\n")
            verified_md.seek(0)
            with TextIOWrapper(verified_md, encoding="utf-8") as markdown:
                write_case_report_variant(markdown.read(), restored, variant)
        if windows_lines and variant == "html":
            # WHY: earlier versions wrote both text formats of an evidence report with CRLF on Windows.
            restored.write_bytes(restored.read_bytes().replace(b"\n", b"\r\n"))
        _verify(restored, files.get(variant))
        restored.replace(path)


def verified_case_report_response(paths: dict[str, Path], variant: str, media_type: str) -> FileResponse:
    """Check and serve one generation; the caller holds the run's deliverable lock."""
    path = paths[variant]
    resources = ExitStack()
    response = None
    try:
        manifest_bytes, files = _manifest(paths["manifest"])
        # WHY: an explicit temp volume may be required for the report bytes' encryption at rest.
        preferred_temp = os.getenv("TMPDIR") or os.getenv("TEMP") or os.getenv("TMP")
        directory = resources.enter_context(_report_stage(preferred_temp))
        if sys.platform == "darwin":
            _require_private_macos_snapshot(directory)
        snapshot = directory / path.name
        if variant == "manifest":
            snapshot.write_bytes(manifest_bytes)
            digest = hashlib.sha256(manifest_bytes).hexdigest()
        else:
            if variant != "md" and not os.path.lexists(path):
                _restore_variant(paths["md"], path, variant, files)
            # WHY: verify the bytes we will send, not a path that a later writer can replace.
            with snapshot.open("wb") as destination:
                digest = _verify(path, files.get(variant), destination)
        response = _ReportFileResponse(resources, snapshot, filename=path.name, media_type=media_type, digest=digest)
        return response
    except (ValueError, RecursionError) as exc:
        raise HTTPException(status_code=409, detail=_REPORT_CONFLICT) from exc
    except OSError as exc:
        raise HTTPException(status_code=503, detail=_REPORT_UNAVAILABLE) from exc
    finally:
        if response is None:
            try:
                resources.close()
            except OSError:
                # WHY: preserve the report-byte verification or staging error even if cleanup is denied.
                _LOGGER.warning("Could not clean up failed report download staging", exc_info=True)
