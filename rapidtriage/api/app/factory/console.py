"""The built web console and the user manual: pages, assets and content security policy."""

from __future__ import annotations

import base64
import functools
import gzip
import hashlib
import mimetypes
import re
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.datastructures import Headers

# Console pages are revalidated on every load: index.html names the hashed bundle, and a page
# kept by heuristic caching (ETag/Last-Modified only) kept loading the previous build after an
# update. The hashed assets themselves stay cacheable.
HTML_CACHE_CONTROL = "no-cache"
WEB_STATIC_DIR = Path(__file__).resolve().parents[3] / "web" / "static"
MANUAL_FILE_NAME = "manual-ko.html"


# Text assets (the console bundle: ~1.8 MB of JS raw, ~0.5 MB gzipped) go out gzip-encoded when
# the client accepts it. Compressed bodies are cached per file version; the file set is the fixed
# bundle, so the cache stays small.
COMPRESSIBLE_TYPES = ("text/", "application/javascript", "application/json", "image/svg+xml")
COMPRESS_MIN_BYTES = 1024


def accepts_gzip(accept_encoding: str) -> bool:
    for part in accept_encoding.split(","):
        coding, _, params = part.strip().partition(";")
        if coding.strip().lower() not in ("gzip", "*"):
            continue
        quality = params.strip().lower()
        if quality.startswith("q="):
            try:
                return float(quality[2:]) > 0
            except ValueError:
                return False
        return True
    return False


@functools.lru_cache(maxsize=256)
def _gzipped(path: str, mtime_ns: int, size: int) -> bytes:
    del mtime_ns, size  # cache key only: a rebuilt file gets a new entry
    return gzip.compress(Path(path).read_bytes(), compresslevel=6, mtime=0)


# WHY: each directive names what the bundle loads: hashed assets and fonts from the server,
# evidence images/media/PDFs as blob: URLs (small SVGs and CSS icons as data: URLs), the PDF in a
# blob: iframe, and one worker of the bundle, which reads the PDFs of the thumbnail view. Styles come only from the bundle's stylesheets; React and the
# panel library set styles through the CSSOM, which per the CSP specification style-src does not
# govern. frame-ancestors is 'self', not 'none': per the CSP specification a blob: document
# inherits its creator's policy, and public Safari reports say Safari then enforces that inherited
# frame-ancestors on the blob: PDF iframe, so 'none' renders the evidence PDF preview blank (not
# reproduced in Safari here). Every other response keeps frame-ancestors 'none'.
CONSOLE_CSP_DIRECTIVES = (
    "default-src 'self'",
    "script-src 'self'{script_hashes}",
    "style-src 'self'",
    "img-src 'self' data: blob:",
    "media-src 'self' blob:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "frame-src blob:",
    "worker-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'self'",
)
# WHY: evidence: a PDF is read by this worker, which a response of its own policy keeps from everything but the files of the
# console: character maps and fonts, and two image decoders in JavaScript (script-src), so that neither eval nor WebAssembly
# has to be allowed.
PDF_WORKER_CSP = "default-src 'none'; script-src 'self'; connect-src 'self'"
PDF_WORKER_NAME = "pdf.worker"
# WHY: matches the console's frame-ancestors 'self' for browsers that read only X-Frame-Options
# (the CSP specification has frame-ancestors take precedence where both are present).
CONSOLE_FRAME_OPTIONS = "SAMEORIGIN"
_INLINE_SCRIPT = re.compile(rb"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
_SRC_ATTRIBUTE = re.compile(rb"(?:^|\s)src\s*=", re.IGNORECASE)
_INLINE_STYLE = re.compile(rb"<style\b[^>]*>(.*?)</style\s*>", re.IGNORECASE | re.DOTALL)


def _csp_hash(text: bytes) -> str:
    # WHY: per the HTML and CSP specifications the hash covers the element's text after the
    # parser turns CR LF / CR into LF, so a CRLF checkout must hash the same bytes.
    body = text.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    return f"'sha256-{base64.b64encode(hashlib.sha256(body).digest()).decode('ascii')}'"


@functools.lru_cache(maxsize=8)
def _console_csp(path: str, mtime_ns: int, size: int) -> str:
    del mtime_ns, size
    hashes = []
    for match in _INLINE_SCRIPT.finditer(Path(path).read_bytes()):
        if _SRC_ATTRIBUTE.search(match.group(1)):
            continue
        hashes.append(f" {_csp_hash(match.group(2))}")
    return "; ".join(CONSOLE_CSP_DIRECTIVES).replace("{script_hashes}", "".join(hashes))


def console_content_security_policy(page: Path) -> str:
    """The CSP for a console HTML page: its inline scripts admitted by hash, read from the page served."""
    stat = page.stat()
    return _console_csp(str(page), stat.st_mtime_ns, stat.st_size)


@functools.lru_cache(maxsize=2)
def _manual_csp(path: str, mtime_ns: int, size: int) -> str:
    del mtime_ns, size
    styles = " ".join(_csp_hash(match.group(1)) for match in _INLINE_STYLE.finditer(Path(path).read_bytes()))
    return (
        f"default-src 'none'; style-src {styles}; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'"
    )


def manual_content_security_policy(page: Path) -> str:
    """The manual's CSP: no script, no request, only its own inline stylesheet (admitted by hash)."""
    stat = page.stat()
    return _manual_csp(str(page), stat.st_mtime_ns, stat.st_size)


class ConsoleStaticFiles(StaticFiles):
    """StaticFiles that marks HTML ``Cache-Control: no-cache`` and gzips text assets."""

    async def get_response(self, path: str, scope):  # type: ignore[no-untyped-def]
        response = await super().get_response(path, scope)
        if response.headers.get("content-type", "").startswith("text/html"):
            response.headers["Cache-Control"] = HTML_CACHE_CONTROL
        return response

    def file_response(self, full_path, stat_result, scope, status_code=200):  # type: ignore[no-untyped-def]
        response = super().file_response(full_path, stat_result, scope, status_code)
        # From the path, as FileResponse does: a 304 carries no Content-Type but still needs Vary.
        content_type = mimetypes.guess_type(str(full_path))[0] or ""
        if content_type == "text/html":
            # WHY: a 304 updates the cached response's headers (HTTP caching specification), so it
            # must carry the page's policy too, not the frame-ancestors-only default.
            response.headers["Content-Security-Policy"] = console_content_security_policy(Path(full_path))
            response.headers["X-Frame-Options"] = CONSOLE_FRAME_OPTIONS
        elif Path(full_path).name.startswith(PDF_WORKER_NAME):
            response.headers["Content-Security-Policy"] = PDF_WORKER_CSP
        if not content_type.startswith(COMPRESSIBLE_TYPES):
            return response
        response.headers["Vary"] = "Accept-Encoding"
        request_headers = Headers(scope=scope)
        if (
            not isinstance(response, FileResponse)
            or status_code != 200
            or stat_result.st_size < COMPRESS_MIN_BYTES
            or "range" in request_headers
            or not accepts_gzip(request_headers.get("accept-encoding", ""))
        ):
            return response
        headers = {
            key: value
            for key, value in response.headers.items()
            if key not in ("content-length", "accept-ranges", "etag")
        }
        headers["Content-Encoding"] = "gzip"
        # Weak: the gzip body is another representation, but If-None-Match (W/ stripped by
        # StaticFiles) still revalidates it against the file's ETag.
        headers["ETag"] = f'W/{response.headers["etag"]}'
        body = _gzipped(str(full_path), stat_result.st_mtime_ns, stat_result.st_size)
        return Response(body, status_code=status_code, headers=headers)


def _mount_console(api: FastAPI) -> None:
    """Serve the built console at ``/v2`` and ``/`` when it is there.

    Python takes file types from the Windows registry, where other software can leave ``.js`` as
    ``text/plain``; a browser then refuses the module scripts (``nosniff``) and the page stays blank.
    """
    mimetypes.add_type("text/javascript", ".js")
    mimetypes.add_type("text/javascript", ".mjs")
    mimetypes.add_type("text/css", ".css")
    v2_dir = WEB_STATIC_DIR / "v2"
    if v2_dir.is_dir():
        api.mount("/v2", ConsoleStaticFiles(directory=v2_dir, html=True), name="rapidtriage-v2")

        @api.get("/", include_in_schema=False)
        def index() -> FileResponse:
            page = v2_dir / "index.html"
            return FileResponse(
                page,
                headers={
                    "Cache-Control": HTML_CACHE_CONTROL,
                    "Content-Security-Policy": console_content_security_policy(page),
                    "X-Frame-Options": CONSOLE_FRAME_OPTIONS,
                },
            )

        @api.get("/favicon.ico", include_in_schema=False)
        def favicon() -> FileResponse:
            return FileResponse(WEB_STATIC_DIR / "favicon.svg", media_type="image/svg+xml")


def _mount_manual(api: FastAPI) -> None:
    """Serve the packaged Korean user manual at ``/manual``.

    No token: an examiner who is stuck on the token screen needs it, and the page is a fixed
    file built from ``docs/rapidtriage-user-guide-ko.md`` that holds no case data.
    """
    page = WEB_STATIC_DIR / MANUAL_FILE_NAME

    @api.get("/manual", include_in_schema=False)
    def manual() -> FileResponse:
        return FileResponse(
            page,
            media_type="text/html; charset=utf-8",
            headers={
                "Cache-Control": HTML_CACHE_CONTROL,
                "Content-Security-Policy": manual_content_security_policy(page),
            },
        )
