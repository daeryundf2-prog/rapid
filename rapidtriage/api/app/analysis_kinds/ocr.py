"""``ocr-batch``: OCR of run images and lookup of stored results."""

from __future__ import annotations

import os
import re
import threading
import unicodedata
from collections import Counter, OrderedDict
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Literal

from fastapi import HTTPException
from pydantic import Field, field_validator, model_validator

from ....core.jobs import is_relative_to
from ....core.local_paths import names_remote_or_device
from ..analyses import (
    ANALYSIS_RUNNER,
    ROWS_FILE_NAME,
    AnalysisContext,
    AnalysisFailure,
    RunScope,
    analyses_root,
)
from ..files_ntfs import ntfs_path_key
from ..jsonl_records import iter_artifact_records, iter_jsonl_records
from .base import _Options


def _row_path_keys(value: object) -> list[str]:
    """``ntfs_path_key`` of ``value`` as given and, for an absolute path, of its resolved form.

    Rows record paths as their walk saw them (resolved roots), older rows and
    callers may spell the same file through a symlinked directory or a
    Windows 8.3 short name: both spellings must find the same stored result.
    """
    keys = [ntfs_path_key(value)]
    text = str(value or "")
    if text and os.path.isabs(text) and not names_remote_or_device(text):
        try:
            resolved = ntfs_path_key(Path(text).resolve())
        except (OSError, RuntimeError, ValueError):
            resolved = None
        if resolved is not None and resolved not in keys:
            keys.append(resolved)
    return keys


# --- OCR batch ----------------------------------------------------------------------

OCR_LANGUAGE_PATTERN = re.compile(r"^[A-Za-z_]{3,16}$")


class OcrTarget(_Options):
    kind: Literal["media-image"] | None = None
    locators: list[str] | None = Field(None, min_length=1, max_length=1000)

    @model_validator(mode="after")
    def _one_target(self) -> OcrTarget:
        if bool(self.kind) == bool(self.locators):
            raise ValueError("대상은 kind(media-image) 또는 locators 중 하나만 지정하세요")
        return self


class OcrBatchOptions(_Options):
    target: OcrTarget = Field(default_factory=lambda: OcrTarget(kind="media-image"))
    max_items: int = Field(50, ge=1, le=1000)
    languages: list[str] = Field(default_factory=lambda: ["kor", "eng"], min_length=1, max_length=8)
    retry_failures: bool = False
    # Filled by prepare from target.locators (client values are overwritten).
    resolved_paths: list[str] | None = None

    @field_validator("languages")
    @classmethod
    def _language_codes(cls, value: list[str]) -> list[str]:
        for item in value:
            if not OCR_LANGUAGE_PATTERN.fullmatch(item):
                raise ValueError(f"OCR 언어 코드가 올바르지 않습니다: {item!r} (예: kor, eng)")
        return value


def _artifact_payload(scope: RunScope, kind: str) -> tuple[dict[str, object], Path] | None:
    try:
        path = scope.store.output_path(scope.run_id, f"artifacts_{kind}")
        return scope.store.read_output(scope.run_id, f"artifacts_{kind}"), path
    except (KeyError, RuntimeError, PermissionError, FileNotFoundError, OSError):
        return None


def _locator_path(scope: RunScope, locator: str) -> str:
    text = locator.strip()
    for prefix, kind in (("/artifacts/", "media-image"), ("/candidates/", None)):
        if not text.startswith(prefix):
            continue
        tail = text[len(prefix):]
        if not (tail.isascii() and tail.isdigit()):
            raise HTTPException(status_code=400, detail=f"로케이터 형식이 올바르지 않습니다: {locator}")
        index = int(tail)
        if kind is not None:
            loaded = _artifact_payload(scope, kind)
            if loaded is None:
                raise HTTPException(status_code=400, detail="이 처리 작업에는 미디어 이미지 결과가 없습니다")
            payload, payload_path = loaded
            for _record_index, row in iter_artifact_records(payload, payload_path=payload_path, start=index, limit=1):
                return str(row.get("path") or "")
            raise HTTPException(status_code=400, detail=f"로케이터에 해당하는 행이 없습니다: {locator}")
        try:
            files = scope.store.read_output(scope.run_id, "files")
        except (KeyError, RuntimeError, PermissionError, FileNotFoundError, OSError) as exc:
            raise HTTPException(status_code=400, detail="이 처리 작업에는 파일 목록이 없습니다") from exc
        candidates = files.get("candidates") if isinstance(files.get("candidates"), list) else []
        if index >= len(candidates) or not isinstance(candidates[index], Mapping):
            raise HTTPException(status_code=400, detail=f"로케이터에 해당하는 행이 없습니다: {locator}")
        return str(candidates[index].get("path") or "")
    return text


def prepare_ocr_batch(options: OcrBatchOptions, scope: RunScope) -> dict[str, object]:
    payload = options.model_dump()
    payload["resolved_paths"] = None
    if options.target.locators:
        resolved: list[str] = []
        for locator in options.target.locators[: options.max_items]:
            raw = _locator_path(scope, locator)
            path = scope.resolve_input_path(raw, label="OCR 대상")
            if str(path) not in resolved:
                resolved.append(str(path))
        payload["resolved_paths"] = resolved
    return payload


def _media_image_paths(scope: RunScope, limit: int, has_result: Callable[[Path], bool]) -> tuple[list[Path], bool]:
    """``(images, more)``: every listed image that already has a result and at most ``limit`` others.

    WHY: image results copied from an earlier batch must not use up the limit, or the images after the first
    ``limit`` could never be read; ``more`` says some are left.
    """
    from ....core.search import IMAGE_EXTS

    loaded = _artifact_payload(scope, "media-image")
    if loaded is None:
        raise AnalysisFailure("이 처리 작업에는 미디어 이미지(media-image) 결과가 없습니다")
    payload, payload_path = loaded
    roots = scope.input_roots()
    seen: set[str] = set()
    paths: list[Path] = []
    pending = 0
    for _index, row in iter_artifact_records(payload, payload_path=payload_path):
        raw = str(row.get("path") or "")
        if not raw or raw in seen:
            continue
        seen.add(raw)
        path = Path(raw)
        if path.suffix.lower() not in IMAGE_EXTS or not path.is_file():
            continue
        resolved = path.resolve()
        if not any(resolved == root or is_relative_to(resolved, root) for root in roots):
            continue
        if not has_result(resolved):
            if pending >= limit:
                return paths, True
            pending += 1
        paths.append(resolved)
    return paths, False


def _default_ocr_engine():
    """``(cv2, pytesseract)`` or raise with the reason (same engine as search OCR)."""
    import cv2
    import pytesseract

    pytesseract.get_tesseract_version()
    return cv2, pytesseract


# Tests replace this hook to fake the OCR engine.
OCR_ENGINE_LOADER = _default_ocr_engine

OCR_ENGINE_MISSING_MESSAGE = "OCR 엔진(tesseract)을 찾을 수 없습니다. tesseract를 설치하고 PATH에 추가하세요."


def ocr_engine_error(exc: BaseException) -> str:
    """Korean reason for an unusable OCR engine (no English library text in the message)."""
    if isinstance(exc, ModuleNotFoundError):
        module = exc.name or "pytesseract/opencv"
        return f"OCR 모듈({module})이 설치되어 있지 않습니다. Rapid OCR 의존성(pytesseract, opencv-python)을 설치하세요."
    text = f"{type(exc).__name__} {exc}".lower()
    if "notfound" in text or "not installed" in text or "not in your path" in text or isinstance(exc, FileNotFoundError):
        return OCR_ENGINE_MISSING_MESSAGE
    return f"OCR 엔진(tesseract)을 사용할 수 없습니다({type(exc).__name__}). tesseract 설치와 PATH를 확인하세요."


def _engine_missing_text(text: str) -> bool:
    lowered = text.lower()
    return "tesseractnotfound" in lowered or "not installed" in lowered or "not in your path" in lowered


def _is_engine_missing(exc: BaseException) -> bool:
    return type(exc).__name__ == "TesseractNotFoundError" or _engine_missing_text(str(exc))


OCR_ROW_FAILED_PREFIX = "OCR 실패: "
OCR_ROW_REASONS = {
    "missing": OCR_ENGINE_MISSING_MESSAGE,
    "decode": "이미지를 디코딩할 수 없습니다",
    "refused": "디코딩 전 검사(형식·픽셀 수)를 통과하지 못해 OCR하지 않았습니다(메모리 보호, 사유는 error_detail)",
    "language": "OCR 언어 데이터를 불러올 수 없습니다. tesseract 언어 데이터(tessdata) 설치를 확인하세요.",
    "read": "이미지 파일을 읽을 수 없습니다",
    "other": "이미지를 처리하지 못했습니다(원문은 error_detail)",
}
OCR_ROW_ERRORS = frozenset(OCR_ROW_FAILED_PREFIX + reason for reason in OCR_ROW_REASONS.values())
# WHY: OCR artifact rows stored by builds that only checked the pixel count keep that row text; they were
# refused before decoding (the size is in error_detail), so they are served with the "refused" text.
OCR_ROW_ERROR_ALIASES = {
    OCR_ROW_FAILED_PREFIX + "픽셀 수가 디코딩 상한을 넘어 OCR하지 않았습니다(메모리 보호, 크기는 error_detail)": "refused",
}


class OcrDecodeRefused(Exception):
    """OpenCV must not decode the image (media.opencv_decode_refusal); the message is the Korean reason."""


def ocr_row_error(exc: BaseException | str) -> str:
    """Korean per-row OCR error (the raw library text goes to ``details.error_detail``)."""
    text = exc if isinstance(exc, str) else f"{type(exc).__name__}: {exc}"
    lowered = text.lower()
    if isinstance(exc, OcrDecodeRefused):
        reason = "refused"
    elif _engine_missing_text(text):
        reason = "missing"
    elif "디코딩" in text or "decode" in lowered:
        reason = "decode"
    elif "language" in lowered or "data file" in lowered or "tessdata" in lowered:
        reason = "language"
    elif isinstance(exc, OSError) or "permission" in lowered or "no such file" in lowered:
        reason = "read"
    else:
        reason = "other"
    return OCR_ROW_FAILED_PREFIX + OCR_ROW_REASONS[reason]


def korean_ocr_row_details(details: Mapping[str, object]) -> dict[str, object]:
    """OCR row details whose ``error`` is one of the Korean row errors; other text moves to ``error_detail``.

    Rows stored before row errors were Korean (``"OCR 실패: <library text>"``)
    are served and copied with the Korean error and the original text kept.
    """
    result = dict(details)
    error = result.get("error")
    if isinstance(error, str) and error in OCR_ROW_ERROR_ALIASES:
        result["error"] = OCR_ROW_FAILED_PREFIX + OCR_ROW_REASONS[OCR_ROW_ERROR_ALIASES[error]]
    elif isinstance(error, str) and error and error not in OCR_ROW_ERRORS:
        result["error_detail"] = result.get("error_detail") or error
        result["error"] = ocr_row_error(error.removeprefix(OCR_ROW_FAILED_PREFIX))
    return result


def ocr_image(engine, path: Path, languages: str) -> dict[str, object]:
    """OCR one image: ``{text, confidence}`` from one ``image_to_data`` pass.

    The content format and header size are checked first (media.opencv_decode_refusal):
    a small file can claim a canvas that OpenCV would allocate in full.
    """
    from ....artifacts.media import opencv_decode_refusal
    from ....core.image_io import imread_unicode_safe

    if reason := opencv_decode_refusal(path):
        raise OcrDecodeRefused(reason)
    cv2, pytesseract = engine
    image = imread_unicode_safe(cv2, path)
    if image is None:
        raise OSError("이미지를 디코딩할 수 없습니다")
    data = pytesseract.image_to_data(image, lang=languages, output_type=pytesseract.Output.DICT)
    lines: OrderedDict[tuple[object, ...], list[str]] = OrderedDict()
    confidences: list[float] = []
    for index, word in enumerate(data.get("text") or []):
        word = str(word or "").strip()
        if not word:
            continue
        key = tuple((data.get(name) or [0] * (index + 1))[index] for name in ("block_num", "par_num", "line_num"))
        lines.setdefault(key, []).append(word)
        try:
            confidence = float((data.get("conf") or [])[index])
        except (TypeError, ValueError, IndexError):
            continue
        if confidence >= 0:
            confidences.append(confidence)
    text = "\n".join(" ".join(words) for words in lines.values())
    return {"text": text, "confidence": round(sum(confidences) / len(confidences), 1) if confidences else None}


def run_ocr_batch(ctx: AnalysisContext) -> None:
    import time

    options: OcrBatchOptions = ctx.options  # type: ignore[assignment]
    languages = "+".join(options.languages)
    own_id = str(ctx.state.get("analysis_id"))
    earlier = [state for state in ANALYSIS_RUNNER.list_states(ctx.scope.output_dir) if state.get("analysis_id") != own_id]

    def stored(path: Path) -> dict[str, object] | None:
        """The earlier result this batch copies instead of reading ``path`` again."""
        found = find_ocr_result(ctx.scope.output_dir, path, states=earlier, languages=languages)
        if found is None and not options.retry_failures:
            found = find_ocr_result(ctx.scope.output_dir, path, states=earlier, include_failed=True, languages=languages)
        return found

    if options.resolved_paths is not None:
        paths = [Path(item) for item in options.resolved_paths]
        capped = len(options.target.locators or ()) > options.max_items
    else:
        ctx.set_message("미디어 이미지 목록 작성 중")
        paths, capped = _media_image_paths(ctx.scope, options.max_items, lambda path: stored(path) is not None)
    cap_note = ""
    if capped and options.resolved_paths is not None:
        cap_note = f" 고른 {len(options.target.locators or ()):,}개 중 앞 {options.max_items:,}개만 처리했습니다. 최대 항목 수를 늘리세요."
    elif capped:
        cap_note = f" 한 번에 {options.max_items:,}장까지만 OCR하므로 남은 이미지가 있습니다. 다시 실행하면 이어서 처리합니다."
    ctx.set_total(len(paths), unit="이미지", message=f"이미지 {len(paths)}장")
    engine = None
    counts: Counter[str] = Counter()
    reused = 0

    def summarize(engine_error: str | None = None, engine_detail: str | None = None) -> None:
        ctx.summary.update(
            {
                "image_count": len(paths),
                "status_counts": dict(counts),
                # ok + empty: OCR ran (empty = no text found); failed includes copied earlier failures.
                "succeeded_count": counts["ok"] + counts["empty"],
                "failed_count": counts["failed"],
                "reused_count": reused,
                "languages": options.languages,
                "engine_error": engine_error,
                "engine_error_detail": engine_detail,
                "max_items": options.max_items,
                "max_items_reached": capped,
                "limitation": "OCR 텍스트는 원본 이미지와 대조한 뒤 인용하세요."
                + cap_note,
            }
        )

    def engine_unavailable(exc: BaseException) -> AnalysisFailure:
        # Every remaining image would fail the same way: end the analysis failed.
        message = ocr_engine_error(exc)
        summarize(message, f"{type(exc).__name__}: {exc}")
        return AnalysisFailure(message)

    for path in paths:
        ctx.check_cancel()
        previous = stored(path)
        if previous is not None:
            details = korean_ocr_row_details({key: previous.get(key) for key in OCR_DETAIL_KEYS})
            details["reused_from"] = previous.get("analysis_id")
            reused += 1
        else:
            started = time.monotonic()
            details = {"source_path": str(path), "language": languages, "text": "", "text_length": 0, "confidence": None}
            if engine is None:
                try:
                    engine = OCR_ENGINE_LOADER()
                except Exception as exc:  # missing binary or module
                    raise engine_unavailable(exc) from exc
            try:
                result = ocr_image(engine, path, languages)
                text = str(result.get("text") or "")
                details.update(
                    {
                        "text": text,
                        "text_length": len(text),
                        "confidence": result.get("confidence"),
                        "status": "ok" if text.strip() else "empty",
                        "error": None,
                    }
                )
            except Exception as exc:
                if _is_engine_missing(exc):
                    raise engine_unavailable(exc) from exc
                details.update({"status": "failed", "error": ocr_row_error(exc), "error_detail": f"{type(exc).__name__}: {exc}"})
            details["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        counts[str(details.get("status"))] += 1
        ctx.write_row(ctx.row(details, path=str(path)))
        ctx.advance(message=f"{path.name} · {details.get('status')}")
    summarize()


OCR_DETAIL_KEYS = ("source_path", "text", "text_length", "confidence", "language", "elapsed_ms", "status", "error", "error_detail")
_OCR_INDEX_LOCK = threading.Lock()
_OCR_INDEX_CACHE: OrderedDict[tuple[str, int, int, int], _OcrIndex] = OrderedDict()
OCR_INDEX_CACHE_MAX_ENTRIES = 16


def _exact_path_keys(value: object) -> list[str]:
    """NFC spelling of ``value`` as given and, for an absolute path, of its resolved form (case and separators kept)."""
    text = str(value or "")
    keys = [unicodedata.normalize("NFC", text)]
    if text and os.path.isabs(text) and not names_remote_or_device(text):
        try:
            resolved = unicodedata.normalize("NFC", str(Path(text).resolve()))
        except (OSError, RuntimeError, ValueError):
            resolved = None
        if resolved is not None and resolved not in keys:
            keys.append(resolved)
    return keys


class _OcrIndex:
    """Rows of one ``ocr-batch`` by exact source path, plus loose aliases (case, separators) to every exact path."""

    __slots__ = ("aliases", "exact")

    def __init__(self) -> None:
        self.exact: dict[str, dict[str, object]] = {}
        self.aliases: dict[str, set[str]] = {}

    def add(self, source_path: object, details: dict[str, object]) -> None:
        exact_keys = _exact_path_keys(source_path)
        for key in exact_keys:
            self.exact[key] = details
        for alias in _row_path_keys(source_path):
            self.aliases.setdefault(alias, set()).add(exact_keys[0])

    def find(self, source_path: object) -> dict[str, object] | None:
        """The row recorded for exactly ``source_path``; an alias only when it names one recorded path.

        Two distinct files (``Page.png``/``page.png``, a literal backslash
        name and a subdirectory) share a loose alias: when the request matches
        neither exactly, the result is ambiguous and nothing is returned.
        """
        for key in _exact_path_keys(source_path):
            if key in self.exact:
                return self.exact[key]
        candidates: set[str] = set()
        for alias in _row_path_keys(source_path):
            candidates |= self.aliases.get(alias, set())
        if len(candidates) == 1:
            return self.exact[next(iter(candidates))]
        return None


def _ocr_index(rows_path: Path, row_count: int) -> _OcrIndex:
    """Index of the first ``row_count`` records (never a line still being written)."""
    index = _OcrIndex()
    try:
        stat = rows_path.stat()
    except OSError:
        return index
    key = (str(rows_path), row_count, stat.st_size, stat.st_mtime_ns)
    with _OCR_INDEX_LOCK:
        cached = _OCR_INDEX_CACHE.get(key)
        if cached is not None:
            _OCR_INDEX_CACHE.move_to_end(key)
            return cached
    for record_index, _offset, row, _line in iter_jsonl_records(rows_path):
        if record_index >= row_count:
            break
        details = row.get("details") if isinstance(row, Mapping) else None
        if isinstance(details, Mapping) and details.get("source_path"):
            index.add(details["source_path"], dict(details))
    with _OCR_INDEX_LOCK:
        _OCR_INDEX_CACHE[key] = index
        while len(_OCR_INDEX_CACHE) > OCR_INDEX_CACHE_MAX_ENTRIES:
            _OCR_INDEX_CACHE.popitem(last=False)
    return index


def find_ocr_result(
    output_dir: Path,
    source_path: Path | str,
    *,
    states: list[dict[str, object]] | None = None,
    include_failed: bool = False,
    languages: str | None = None,
) -> dict[str, object] | None:
    """Newest stored ``ocr-batch`` result for ``source_path`` (``details`` + ``analysis_id``).

    Published rows survive a batch failure. Failed rows are skipped unless
    ``include_failed`` (older text then wins over a newer failure); with
    ``languages`` so are rows read with other OCR languages.
    ``states`` is the run's analysis list (newest first), taken once per batch
    by callers that loop. The image viewer checks it before reporting "no OCR
    sidecar". The returned ``source_path`` is the row's recorded path, not the
    request's spelling.
    """
    if states is None:
        states = ANALYSIS_RUNNER.list_states(output_dir)
    for state in states:
        if state.get("kind") != "ocr-batch" or state.get("status") not in {"completed", "cancelled", "running", "failed"}:
            continue
        rows_path = analyses_root(output_dir) / str(state.get("analysis_id")) / ROWS_FILE_NAME
        try:
            found = _ocr_index(rows_path, int(state.get("row_count") or 0)).find(source_path)
        except OSError:
            # WHY: An unreadable JSONL prefix cannot disqualify an older OCR result.
            continue
        if found is None or not _same_ocr_languages(found.get("language"), languages):
            continue
        if found.get("status") == "failed" and not include_failed:
            continue
        return {**found, "analysis_id": state.get("analysis_id")}
    return None


def _same_ocr_languages(stored: object, wanted: str | None) -> bool:
    # WHY: tesseract reads only the scripts of its languages; an English pass over a Korean evidence image is not its Korean text.
    return not wanted or not stored or set(str(stored).split("+")) == set(wanted.split("+"))
