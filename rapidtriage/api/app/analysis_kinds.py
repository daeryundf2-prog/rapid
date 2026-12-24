"""Kind runners for the analysis workbench (plan P1 §3.2).

Every runner calls an existing core function and only adapts its output to
``<kind>-row`` records, progress units and cancellation checks:

* ``carve`` -- ``core.carving`` (signature selection + ``_scan_source``, the
  same per-file scan ``run_bounded_carving`` uses), one source file per unit;
* ``vsc-discover`` / ``vsc-compare`` / ``vsc-extract`` -- ``core.vsc``;
* ``ntfs-meta`` -- ``core.ntfs_metadata.extract_ntfs_metadata`` (Sleuth Kit)
  and the native ``parse_mft_record_headers`` / ``parse_usn_record_scan``
  parsers plus ``resolve_mft_bounded_path`` for full paths;
* ``ocr-batch`` -- the ``pytesseract`` + ``imread_unicode_safe`` engine the
  search OCR path uses; results are reused by the image viewer
  (``find_ocr_result``);
* ``memory-import`` -- ``MemoryVolatilityProvider.collect`` on a directory;
* ``cross-case`` -- ``core.cross_case.correlate_case_databases`` over run
  case databases;
* ``search-index`` -- ``core.search_index.build.build_search_index`` (the run's
  ``rapidtriage-search.db``; full or incremental per analysis);
* ``triage-flags`` -- ``core.triage_rules.engine.run_triage_flags`` (특이사항
  rules over the run's outputs into ``flags.jsonl`` + ``summary.json``; one
  progress unit per row source);
* ``derived`` -- ``core.derived.engine.run_derived`` (통합 보기 tables
  ``<table>.jsonl`` + ``summary.json`` from the catalogue's semantic column tags;
  one progress unit per row source);
* ``url-carve`` -- ``core.url_carving.scan_url_source`` (R5 L3: ``http(s)://`` URLs in
  ASCII / UTF-16LE from page files, unallocated-space dumps and memory dumps; URL only,
  never page bodies; ``carved-url-candidate`` rows with the URL class; one unit per file). R6 S2:
  the ``image-unallocated`` source reads the NTFS free clusters of a disk image
  (``core.ntfs_unalloc``; one more unit), and ``ntfs-meta`` also extracts ``$Boot`` and writes one
  ``ntfs-volume-information`` row (``core.ntfs_volume``).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import sqlite3
import threading
import unicodedata
from array import array
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ...core.atomic_files import atomic_write_json
from ...core.carving import (
    DEFAULT_MAX_CANDIDATES,
    DEFAULT_MAX_CARVE_BYTES,
    DEFAULT_MAX_SCAN_BYTES,
    SIGNATURE_KINDS,
    STATUS_REJECTED,
    CarvingError,
    _scan_source,
    _select_signatures,
    carved_family,
    normalize_extensions,
)
from ...core.files import RUN_OUTPUT_DIR_PREFIX
from ...core.jobs import is_relative_to
from ...core.link_safe_walk import WalkStats, iter_files_no_links
from ...core.ntfs_logfile import ARTIFACT_TYPE as LOGFILE_TRANSACTION_TYPE
from ...core.ntfs_logfile import LogFileScan, iter_logfile_rows
from ...core.ntfs_timestamps import ARTIFACT_TYPE as TIMESTAMP_MISMATCH_TYPE
from ...core.ntfs_timestamps import mismatch_row as timestamp_mismatch_row
from ...core.ntfs_timestamps import si_before_fn_threshold
from .analyses import (
    ANALYSIS_ID_PATTERN,
    ANALYSIS_ROOTS_ENV,
    ANALYSIS_RUNNER,
    ROWS_FILE_NAME,
    AnalysisContext,
    AnalysisFailure,
    AnalysisSpec,
    RunScope,
    _root_forms,
    _under_any,
    analyses_root,
    extra_analysis_roots,
    run_scope,
)
from .helpers import allowed_source_roots
from .jsonl_records import iter_artifact_records, iter_jsonl_records

GIB = 1024 * 1024 * 1024
# Directory walks check for cancellation every this many walked entries.
CANCEL_CHECK_EVERY = 500


def run_output_pruner(output_dir: Path) -> Callable[[Path], bool]:
    """``prune_dir`` for evidence walks: this run's output dir and any ``rapidtriage-run*`` folder.

    Same rule as ``core.files.iter_evidence_paths`` (the tool's own outputs are
    never re-read as evidence), applied per directory so pruned subtrees are
    never listed (each prune is counted in ``WalkStats.pruned_dirs``). A
    ``mobile-inner`` folder is pruned only when it is this run's own copy folder
    (``<output_dir>/mobile-inner``) or another registered run copy folder -- a
    marker file planted in the evidence never hides it (R6 S2 review).
    """
    from ...core.files import MOBILE_INNER_DIR_NAME, is_tool_output_dir

    own = os.path.normcase(os.path.abspath(output_dir))
    own_inner = (output_dir / MOBILE_INNER_DIR_NAME,)

    def prune(path: Path) -> bool:
        return (
            path.name.startswith(RUN_OUTPUT_DIR_PREFIX)
            or is_tool_output_dir(path, own_dirs=own_inner)
            or os.path.normcase(os.path.abspath(path)) == own
        )

    return prune


def iter_evidence_files(
    ctx: AnalysisContext, root: Path, stats: WalkStats
) -> Iterator[Path]:
    """Files under ``root`` for a kind runner: links never followed, run outputs pruned, cancellable."""
    if root.is_file():
        yield root
        return
    yield from iter_files_no_links(
        root,
        check_cancel=ctx.check_cancel,
        every=CANCEL_CHECK_EVERY,
        prune_dir=run_output_pruner(ctx.scope.output_dir.resolve()),
        stats=stats,
    )


def unreadable_summary(stats: WalkStats) -> dict[str, object]:
    """Folders and files the walk could not open: they were not examined, so the summary names them."""
    return {"unreadable_path_count": len(stats.unreadable_paths), "unreadable_paths": stats.unreadable_paths[:200]}


class _Options(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _row_path_key(value: object) -> str:
    """NFC + casefold path key with ``/`` separators (no leading separator)."""
    text = unicodedata.normalize("NFC", str(value or "")).replace("\\", "/").casefold()
    return text.strip("/")


def _row_path_keys(value: object) -> list[str]:
    """``_row_path_key`` of ``value`` as given and, for an absolute path, of its resolved form.

    Rows record paths as their walk saw them (resolved roots), older rows and
    callers may spell the same file through a symlinked directory or a
    Windows 8.3 short name: both spellings must find the same stored result.
    """
    keys = [_row_path_key(value)]
    text = str(value or "")
    if text and os.path.isabs(text):
        try:
            resolved = _row_path_key(Path(text).resolve())
        except (OSError, RuntimeError, ValueError):
            resolved = None
        if resolved is not None and resolved not in keys:
            keys.append(resolved)
    return keys


# --- carve ----------------------------------------------------------------------


class CarveOptions(_Options):
    ext: list[str] | None = None
    kinds: list[str] | None = None
    max_scan_bytes: int = Field(DEFAULT_MAX_SCAN_BYTES, ge=1, le=16 * GIB)
    max_carve_bytes: int = Field(DEFAULT_MAX_CARVE_BYTES, ge=1, le=GIB)
    max_candidates: int = Field(DEFAULT_MAX_CANDIDATES, ge=1, le=100_000)
    extract: bool = False
    # ``false-positive-rejected`` candidates (length 0) never count toward
    # ``max_candidates``; they are only counted unless this asks for rows too.
    include_rejected: bool = False

    @field_validator("ext", mode="before")
    @classmethod
    def _split_ext(cls, value: object) -> object:
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()] or None
        return value

    @field_validator("kinds")
    @classmethod
    def _known_kinds(cls, value: list[str] | None) -> list[str] | None:
        if not value:
            return None
        wanted = [str(item).strip().lower() for item in value if str(item).strip()]
        unknown = sorted(set(wanted) - set(SIGNATURE_KINDS))
        if unknown:
            raise ValueError(f"알 수 없는 시그니처 종류입니다: {', '.join(unknown)} (가능: {', '.join(SIGNATURE_KINDS)})")
        return wanted or None


def prepare_carve(options: CarveOptions, scope: RunScope) -> dict[str, object]:
    payload = options.model_dump()
    if options.ext:
        payload["ext"] = sorted(normalize_extensions(options.ext))
    return payload


def run_carve(ctx: AnalysisContext) -> None:
    options: CarveOptions = ctx.options  # type: ignore[assignment]
    root = ctx.scope.scan_root()
    if not root.exists():
        raise AnalysisFailure(f"스캔 루트가 없습니다: {root}")
    try:
        signatures = _select_signatures(options.kinds)
    except CarvingError as exc:
        raise AnalysisFailure(str(exc)) from exc
    allowed = normalize_extensions(options.ext)
    ctx.set_message("소스 파일 목록 작성 중")
    # Sources are spooled to disk (one JSON string per line) instead of held in
    # memory: the walk order (names sorted per directory) is deterministic.
    walk_stats = WalkStats()
    spool = ctx.directory / "carve-sources.staging.jsonl"
    source_count = 0
    with spool.open("w", encoding="utf-8") as out:
        for path in iter_evidence_files(ctx, root, walk_stats):
            if allowed and path.suffix.lower() not in allowed:
                continue
            out.write(json.dumps(str(path)) + "\n")
            source_count += 1
    try:
        _carve_sources(ctx, options, root, signatures, spool, source_count, walk_stats)
    finally:
        spool.unlink(missing_ok=True)


def _iter_spooled(spool: Path) -> Iterator[Path]:
    with spool.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield Path(json.loads(line))


def _carve_sources(
    ctx: AnalysisContext,
    options: CarveOptions,
    root: Path,
    signatures,
    spool: Path,
    source_count: int,
    walk_stats: WalkStats,
) -> None:
    carved_dir = ctx.directory / "carved"
    if options.extract:
        carved_dir.mkdir(parents=True, exist_ok=True)
    ctx.set_total(source_count, unit="파일", message=f"소스 파일 {source_count}개")
    candidates = 0
    rejected = 0
    rejected_rows = 0
    scanned_files = 0
    scanned_bytes = 0
    byte_capped = 0
    kind_counts: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()
    skipped: list[dict[str, object]] = []
    cap_reached = False

    def emit(entry: dict[str, object]) -> None:
        # Rows are written as each candidate is built, so a cancel inside a
        # large file keeps the candidates found before it.
        nonlocal candidates, rejected, rejected_rows
        status = str(entry.get("status") or "")
        if status == STATUS_REJECTED:
            rejected += 1
            if not options.include_rejected or rejected_rows >= options.max_candidates:
                return
            rejected_rows += 1
        else:
            candidates += 1
            kind_counts[str(entry.get("kind"))] += 1
        status_counts[status] += 1
        notes = status
        if entry.get("rejected_reason"):
            notes = f"{status}: {entry['rejected_reason']}"
        ctx.write_row(
            ctx.row(
                {
                    "signature_kind": entry.get("kind"),
                    "source_path": entry.get("source_path"),
                    "offset": entry.get("offset"),
                    "offset_hex": f"0x{int(entry.get('offset') or 0):x}",
                    "end_offset": entry.get("end_offset"),
                    "length": entry.get("size"),
                    "sha256": entry.get("sha256"),
                    "extracted_path": entry.get("extracted_path"),
                    "confidence": entry.get("confidence"),
                    "status": status,
                    "extension": entry.get("extension"),
                    "notes": notes,
                    "rejected_reason": entry.get("rejected_reason"),
                    "boundary_method": entry.get("boundary_method"),
                    # R3 §3.3: carved rows surface in their family nodes ("복구됨(카빙)");
                    # structurally rejected header matches are not recovered files.
                    **(
                        {"recovery_method": "rejected"}
                        if status == STATUS_REJECTED
                        else carved_family(str(entry.get("kind") or ""))
                    ),
                    "source_offset": entry.get("offset"),
                },
                path=str(entry.get("source_path") or ""),
            )
        )

    for path in _iter_spooled(spool):
        ctx.check_cancel()
        if candidates >= options.max_candidates:
            cap_reached = True
            break
        try:
            size = path.stat().st_size
        except OSError as exc:
            skipped.append({"path": str(path), "reason": f"stat-error:{exc}"})
            ctx.advance()
            continue
        if size <= 0:
            ctx.advance()
            continue
        try:
            # Cancellation is checked per scan chunk (8 MB) and per candidate,
            # not only per file: a 256 MB source no longer delays a cancel.
            _entries, scanned = _scan_source(
                path,
                read_limit=min(size, options.max_scan_bytes),
                source_root=root,
                output_dir=carved_dir,
                extract=options.extract,
                max_carve_bytes=options.max_carve_bytes,
                remaining=options.max_candidates - candidates,
                signatures=signatures,
                check_cancel=ctx.check_cancel,
                on_entry=emit,
                count_rejected=False,
            )
        except OSError as exc:
            skipped.append({"path": str(path), "reason": f"read-error:{exc}"})
            ctx.advance()
            continue
        scanned_files += 1
        scanned_bytes += scanned
        byte_capped += size > options.max_scan_bytes
        ctx.advance(message=f"{path.name} · 후보 {candidates}건")
    if cap_reached or candidates >= options.max_candidates:
        # Remaining sources are skipped by the cap: the job is done, not 2% done.
        done = ctx.progress_done()
        ctx.set_total(done, message=f"후보 상한 {options.max_candidates}건 도달 · 파일 {done}/{source_count}개 확인")
    ctx.summary.update(
        {
            "source_root": str(root),
            "source_file_count": source_count,
            # Symlinks/junctions are never followed (evidence integrity); counted here.
            "skipped_link_count": walk_stats.skipped_links,
            "pruned_output_dir_count": walk_stats.pruned_dirs,
            **unreadable_summary(walk_stats),
            "scanned_file_count": scanned_files,
            "scanned_byte_count": scanned_bytes,
            "candidate_count": candidates,
            # Structurally rejected header matches: never counted toward the cap.
            "rejected_count": rejected,
            "rejected_row_count": rejected_rows,
            "candidate_cap_reached": cap_reached or candidates >= options.max_candidates,
            "kind_counts": dict(kind_counts),
            "status_counts": dict(status_counts),
            "skipped_count": len(skipped),
            "skipped": skipped[:200],
            "extract_dir": str(carved_dir) if options.extract else None,
            "byte_capped_source_count": byte_capped,
            "limitation": "시그니처 카빙은 선별 보조 수단입니다. 후보는 헥스 뷰어에서 offset을 확인한 뒤 인용하세요."
            + (
                f" 파일당 스캔 상한({options.max_scan_bytes:,}바이트)보다 큰 파일 {byte_capped:,}개는 앞부분만 검사했습니다."
                if byte_capped
                else ""
            ),
        }
    )


# --- URL carving (R5 L3) ----------------------------------------------------------------


URL_CARVE_PARSER_VERSION = "url-carve-v1"
IMAGE_UNALLOCATED_SOURCE = "image-unallocated"
IMAGE_ONLY_OPTIONS_MESSAGE = (
    "image_path·partition_start_sector는 소스 종류에 '이미지 미할당 영역'(image-unallocated)을 고를 때만 씁니다"
)
# Windows between progress messages of an image-unallocated scan (64 x 8 MiB = 512 MiB).
IMAGE_PROGRESS_EVERY_WINDOWS = 64


class UrlCarveOptions(_Options):
    sources: list[Literal["pagefile", "unallocated", "memory-dump", "image-unallocated"]] = Field(
        default_factory=lambda: ["pagefile", "unallocated"], min_length=1
    )
    max_scan_bytes: int = Field(4 * GIB, ge=1, le=64 * GIB)
    max_candidates: int = Field(50_000, ge=1, le=500_000)
    ascii_urls: bool = True
    utf16_urls: bool = True
    # R6 S2 ``image-unallocated``: the disk image (E01/raw; omitted: the run's source image) and
    # its NTFS partition (omitted: found from the partition table / NTFS boot sector).
    image_path: str | None = None
    partition_start_sector: int | None = Field(None, ge=0)

    @model_validator(mode="after")
    def _image_options_need_image_source(self) -> UrlCarveOptions:
        if IMAGE_UNALLOCATED_SOURCE not in self.sources and (self.image_path or self.partition_start_sector is not None):
            raise ValueError(IMAGE_ONLY_OPTIONS_MESSAGE)
        return self


def prepare_url_carve(options: UrlCarveOptions, scope: RunScope) -> dict[str, object]:
    """``image-unallocated``: the image resolves like ``ntfs-meta`` (``image_path`` under the input
    roots, else the run's source file); a raw ``$MFT`` is not a disk image."""
    payload = options.model_dump()
    if IMAGE_UNALLOCATED_SOURCE not in options.sources:
        return payload
    if options.image_path:
        image = scope.resolve_input_path(options.image_path, label="디스크 이미지")
        if not image.is_file():
            raise HTTPException(
                status_code=400,
                detail=f"지정한 image_path가 파일이 아닙니다: {image}. 디스크 이미지(E01/raw)를 지정하세요",
            )
    else:
        image = scope.source_path()
        if image is None or not image.is_file():
            raise HTTPException(
                status_code=400,
                detail=(
                    "이미지 미할당 영역 URL 카빙에는 디스크 이미지(E01/raw)가 필요합니다. "
                    f"이 처리 작업의 소스는 파일이 아닙니다: {image}. image_path 옵션으로 이미지를 지정하세요"
                ),
            )
    if raw_mft_record_size(image) is not None:
        raise HTTPException(
            status_code=400,
            detail=f"추출한 $MFT 파일은 디스크 이미지가 아닙니다: {image}. E01/raw 디스크 이미지를 지정하세요",
        )
    payload["image_path"] = str(image)
    return payload


class _UrlCarveTally:
    """Row writer + counters shared by the file sources and the image-unallocated source."""

    def __init__(self, ctx: AnalysisContext) -> None:
        self.ctx = ctx
        self.candidates = 0
        self.kind_counts: Counter[str] = Counter()
        self.class_counts: Counter[str] = Counter()
        self.encoding_counts: Counter[str] = Counter()

    def write(self, entry: Mapping[str, object], *, path: str, kind: str, extra: Mapping[str, object]) -> None:
        from ...core.url_carving import SOURCE_LABELS

        self.candidates += 1
        self.kind_counts[kind] += 1
        self.encoding_counts[str(entry.get("encoding"))] += 1
        if entry.get("url_class"):
            self.class_counts[str(entry["url_class"])] += 1
        self.ctx.write_row(
            self.ctx.row(
                {
                    **entry,
                    "source_path": path,
                    "source_kind": kind,
                    "source_kind_label": SOURCE_LABELS[kind],
                    "source_offset": entry.get("offset"),
                    **extra,
                    "recovery_method": "carved-url",
                    "parser_version": URL_CARVE_PARSER_VERSION,
                },
                path=path,
                artifact_type="carved-url-candidate",
            )
        )


def run_url_carve(ctx: AnalysisContext) -> None:
    from ...core.derived.url_classes import load_url_classes
    from ...core.url_carving import (
        UrlCarveState,
        scan_url_source,
        source_kind,
    )

    options: UrlCarveOptions = ctx.options  # type: ignore[assignment]
    if not (options.ascii_urls or options.utf16_urls):
        raise AnalysisFailure("ASCII와 UTF-16LE 중 하나 이상을 선택하세요")
    wanted = set(options.sources) - {IMAGE_UNALLOCATED_SOURCE}
    want_image = IMAGE_UNALLOCATED_SOURCE in options.sources
    walk_stats = WalkStats()
    sources: list[tuple[Path, str]] = []
    root: Path | None = None
    if wanted:
        root = ctx.scope.scan_root()
        if not root.exists():
            raise AnalysisFailure(f"스캔 루트가 없습니다: {root}")
        ctx.set_message("소스 파일 목록 작성 중")
        sources = [
            (path, kind)
            for path in iter_evidence_files(ctx, root, walk_stats)
            if (kind := source_kind(path)) is not None and kind in wanted
        ]
    units = len(sources) + (1 if want_image else 0)
    ctx.set_total(units, unit="파일", message=f"소스 파일 {len(sources)}개" + (" + 이미지 미할당 영역" if want_image else ""))
    try:
        url_classes = load_url_classes()
    except Exception:  # URL classes are a label; a broken rule file never stops the carve
        url_classes = None
    state = UrlCarveState(url_classes, options.max_candidates)
    tally = _UrlCarveTally(ctx)
    scanned_bytes = 0
    byte_capped = 0
    skipped: list[dict[str, object]] = []
    for path, kind in sources:
        ctx.check_cancel()
        if state.capped:
            break
        try:
            size = path.stat().st_size
            entries, scanned = scan_url_source(
                path,
                state=state,
                read_limit=min(size, options.max_scan_bytes),
                ascii_urls=options.ascii_urls,
                utf16_urls=options.utf16_urls,
                check_cancel=ctx.check_cancel,
            )
        except OSError as exc:
            skipped.append({"path": str(path), "reason": f"read-error:{exc}"[:300]})
            ctx.advance()
            continue
        scanned_bytes += scanned
        byte_capped += scanned < size
        for entry in sorted(entries, key=lambda item: int(item.get("offset") or 0)):
            tally.write(
                entry,
                path=str(path),
                kind=kind,
                extra={"source_scanned_bytes": scanned, "source_truncated": scanned < size},
            )
        ctx.advance(message=f"{path.name} · URL 후보 {tally.candidates}건")
    image_summary: dict[str, object] = {}
    if want_image and not state.capped:
        image_summary = _carve_image_unallocated(ctx, options, state, tally, sole_source=not sources)
        scanned_bytes += int(image_summary.get("image_unallocated_scanned_bytes") or 0)
    if state.capped:
        done = ctx.progress_done()
        ctx.set_total(done, message=f"URL 후보 상한 {options.max_candidates}건 도달 · 소스 {done}/{units}개 확인")
    ctx.summary.update(
        {
            "source_root": str(root) if root is not None else None,
            "source_file_count": len(sources),
            "skipped_link_count": walk_stats.skipped_links,
            "pruned_output_dir_count": walk_stats.pruned_dirs,
            "scanned_byte_count": scanned_bytes,
            "candidate_count": tally.candidates,
            "candidate_cap_reached": state.capped,
            "kind_counts": dict(tally.kind_counts),
            "encoding_counts": dict(tally.encoding_counts),
            "url_class_counts": dict(tally.class_counts),
            "skipped_count": len(skipped),
            "skipped": skipped[:200],
            "byte_capped_source_count": byte_capped,
            **unreadable_summary(walk_stats),
            **image_summary,
            "limitation": (
                "URL 카빙 후보는 페이지 파일·미할당 영역·메모리 덤프에 남은 URL 문자열입니다. 방문했다는 증거가 아니며 "
                "주변 바이트(페이지 본문)는 저장하지 않습니다. 토큰이 든 질의 값은 가리고 원본 URL의 SHA-256만 둡니다. "
                "hiberfil.sys는 압축되어 있어 검사하지 않습니다."
                + (
                    " 이미지 미할당 영역은 $Bitmap 기준 NTFS 미할당 클러스터만 읽으며 오프셋은 이미지(미디어) 절대 바이트 "
                    "오프셋입니다(E01 파일의 바이트 위치가 아님). 슬랙 공간·VSS·NTFS 밖 영역은 읽지 않습니다."
                    if want_image
                    else ""
                )
            ),
        }
    )


def _carve_image_unallocated(
    ctx: AnalysisContext, options: UrlCarveOptions, state, tally: _UrlCarveTally, *, sole_source: bool
) -> dict[str, object]:
    """``image-unallocated``: URLs in the NTFS free clusters of ``options.image_path`` (R6 S2,
    ``core.ntfs_unalloc``). A failure fails the analysis when it is the only source, else it is
    reported in the summary and the file-source rows stay."""
    from ...core.ntfs_unalloc import NtfsUnallocError, ScanStats, open_unallocated_image
    from ...core.url_carving import scan_url_windows

    image = Path(str(options.image_path))
    ctx.set_message("이미지 미할당 영역 계산 중($Boot·$Bitmap)")
    stats = ScanStats()
    try:
        with open_unallocated_image(
            image,
            partition_start_sector=options.partition_start_sector,
            work_dir=ctx.directory / "unalloc",
            check_cancel=ctx.check_cancel,
        ) as source:
            runs = source.runs
            total = source.unallocated_bytes
            ctx.set_message(f"미할당 구간 {len(runs.runs):,}개 · {total / GIB:.2f} GiB 중 최대 {options.max_scan_bytes / GIB:.2f} GiB 스캔")

            read_error: list[str] = []

            def windows():
                # R6 S2 review: a read error mid-scan (EWF chunk / truncated image) keeps the
                # candidates found so far; the summary marks the scan partial with the error.
                iterator = source.windows(options.max_scan_bytes, stats=stats, check_cancel=ctx.check_cancel)
                while True:
                    try:
                        window = next(iterator)
                    except StopIteration:
                        return
                    except (OSError, ValueError, OverflowError, NtfsUnallocError) as exc:
                        read_error.append(f"{type(exc).__name__}: {exc}"[:300])
                        return
                    if stats.windows % IMAGE_PROGRESS_EVERY_WINDOWS == 0:
                        ctx.set_message(f"이미지 미할당 영역 {stats.bytes_read / GIB:.2f} GiB 스캔 · URL 후보 {tally.candidates + len(state.seen)}건")
                    yield window.data, window.image_offset, window.cutoff

            entries = scan_url_windows(windows(), state=state, ascii_urls=options.ascii_urls, utf16_urls=options.utf16_urls)
            truncated = stats.bytes_read < total or runs.truncated or bool(read_error)
            start_sector = source.partition.get("start_sector")
            for entry in sorted(entries, key=lambda item: int(item.get("offset") or 0)):
                tally.write(
                    entry,
                    path=str(image),
                    kind=IMAGE_UNALLOCATED_SOURCE,
                    extra={
                        "cluster": source.cluster_at(int(entry.get("offset") or 0)),
                        "partition_start_sector": start_sector,
                        "source_scanned_bytes": stats.bytes_read,
                        "source_truncated": truncated,
                    },
                )
            summary: dict[str, object] = {
                "image_unallocated_status": "partial" if read_error else "scanned",
                "image_path": str(image),
                "image_media_kind": source.media_kind,
                "image_partition": source.partition,
                "image_cluster_size": source.cluster_size,
                "image_total_clusters": source.total_clusters,
                "image_bitmap_method": source.bitmap_method,
                "image_unallocated_run_count": len(runs.runs),
                "image_unallocated_runs_truncated": runs.truncated,
                "image_unallocated_bytes": total,
                "image_unallocated_scanned_bytes": stats.bytes_read,
                "image_unallocated_truncated": truncated,
            }
            if read_error:
                summary["image_unallocated_error"] = f"이미지 미할당 영역을 읽는 중 오류로 중단했습니다(찾은 후보는 유지): {read_error[0]}"
    except NtfsUnallocError as exc:
        message = (
            f"이미지 미할당 영역을 읽지 못했습니다: {exc}. Sleuth Kit의 blkls로 미할당 영역을 덤프해 이름에 "
            "'blkls' 또는 'unalloc'이 든 파일로 입력 폴더에 두고 '미할당 영역 덤프' 소스로 실행할 수도 있습니다"
        )
        if sole_source:
            raise AnalysisFailure(message) from exc
        ctx.advance()
        return {"image_unallocated_status": "failed", "image_unallocated_error": message, "image_path": str(image)}
    ctx.advance(message=f"이미지 미할당 영역 · URL 후보 {tally.candidates}건")
    return summary


# --- VSC ------------------------------------------------------------------------


class VscDiscoverOptions(_Options):
    # The scan root's parent is searched at most one level deep (plan §3.2).
    max_depth: int = Field(1, ge=0, le=1)


def run_vsc_discover(ctx: AnalysisContext) -> None:
    from ...core.vsc import VscCompareError, discover_vsc_snapshot_roots

    options: VscDiscoverOptions = ctx.options  # type: ignore[assignment]
    root = ctx.scope.scan_root()
    ctx.set_total(1, unit="디렉터리", message=f"{root} 주변 스냅샷 폴더 탐색 중")
    try:
        # Outside-root search roots/candidates are skipped before any filesystem call.
        payload = discover_vsc_snapshot_roots(
            root,
            max_depth=options.max_depth,
            allowed_roots=ctx.scope.input_roots(),
            check_cancel=ctx.check_cancel,
            skip_links=True,
            exclude_dirs=[ctx.scope.output_dir],
        )
    except VscCompareError as exc:
        raise AnalysisFailure(f"VSC 탐색 실패: {exc}") from exc
    excluded = _confine_discovery(payload, ctx.scope)
    _write_json(ctx.directory / "vsc-discovery.json", payload)
    for snapshot in payload.get("snapshots") or []:
        ctx.write_row(
            ctx.row(
                {
                    "snapshot_root": snapshot.get("path"),
                    "label": snapshot.get("label"),
                    "score": snapshot.get("score"),
                    "reason": snapshot.get("reason"),
                    "file_count_bounded": snapshot.get("file_count_sample"),
                    "exists": snapshot.get("exists"),
                }
            )
        )
    ctx.advance()
    ctx.summary.update(
        {
            "current_root": payload.get("current_root"),
            "search_roots": payload.get("search_roots"),
            "snapshot_count": payload.get("snapshot_count"),
            "excluded_outside_roots": excluded,
            "limitation": payload.get("operator_note"),
        }
    )


def _confine_discovery(payload: dict[str, object], scope: RunScope) -> int:
    """Drop outside-root snapshots/search roots from a discovery payload (in place); return the excluded count.

    The core walk already skips them; this keeps every written payload free of
    paths compare/extract would refuse even if a candidate resolved elsewhere.
    """
    from ...core.vsc import is_run_output_dir, stable_json_hash

    excluded = int(payload.get("excluded_outside_roots") or 0)
    snapshots = [row for row in payload.get("snapshots") or [] if isinstance(row, Mapping)]
    own_output = [scope.output_dir.resolve()]
    # The run's own outputs (e.g. analyses/<id>/extract copies named after a
    # snapshot) are never offered as snapshots; they are not "outside" either.
    snapshots = [row for row in snapshots if not is_run_output_dir(Path(str(row.get("path") or "")), own_output)]
    kept = [row for row in snapshots if scope.allows_input(str(row.get("path") or ""))]
    excluded += len(snapshots) - len(kept)
    payload["snapshots"] = kept
    payload["snapshot_count"] = len(kept)
    payload["search_roots"] = [str(path) for path in payload.get("search_roots") or [] if scope.allows_input(str(path))]
    payload["excluded_outside_roots"] = excluded
    if "manifest_sha256" in payload:
        payload["manifest_sha256"] = stable_json_hash(payload)
    return excluded


def resolve_snapshot_root(raw: str, scope: RunScope) -> Path:
    """A snapshot directory under the allowed roots (discover results get no exemption)."""
    candidate = scope.resolve_input_path(str(raw), label="스냅샷 루트")
    if not candidate.is_dir():
        raise HTTPException(status_code=400, detail=f"스냅샷 루트가 디렉터리가 아닙니다: {candidate}")
    return candidate


class VscCompareOptions(_Options):
    snapshot_root: str = Field(..., min_length=1)
    hash: bool = False
    case_sensitive: bool = False
    max_records: int = Field(10_000, ge=1, le=1_000_000)


def prepare_vsc_compare(options: VscCompareOptions, scope: RunScope) -> dict[str, object]:
    payload = options.model_dump()
    payload["snapshot_root"] = str(resolve_snapshot_root(options.snapshot_root, scope))
    return payload


def run_vsc_compare(ctx: AnalysisContext) -> None:
    from ...core.vsc import VscCompareError, compare_vsc_snapshots

    options: VscCompareOptions = ctx.options  # type: ignore[assignment]
    root = ctx.scope.scan_root()
    snapshot = Path(options.snapshot_root)
    ctx.set_total(None, unit="파일 인덱스 항목", message="현재 루트와 스냅샷 파일 인덱스 작성 중")
    try:
        payload = compare_vsc_snapshots(
            root,
            [snapshot],
            compute_hashes=options.hash,
            case_sensitive=options.case_sensitive,
            max_records=options.max_records,
            allowed_roots=ctx.scope.input_roots(),
            check_cancel=ctx.check_cancel,
            skip_links=True,
            exclude_dirs=[ctx.scope.output_dir],
        )
    except VscCompareError as exc:
        raise AnalysisFailure(f"VSC 비교 실패: {exc}") from exc
    if isinstance(payload.get("snapshot_discovery"), dict):
        _confine_discovery(payload["snapshot_discovery"], ctx.scope)
    comparisons = payload.get("comparisons") or []
    records = [record for comparison in comparisons for record in comparison.get("records") or []]
    ctx.set_total(len(records), message=f"변경 {len(records)}건 기록 중")
    for record in records:
        ctx.check_cancel()
        status = str(record.get("status") or "")
        side = record.get("current") if status == "added" else record.get("snapshot")
        side = side if isinstance(side, Mapping) else {}
        ctx.write_row(
            ctx.row(
                {
                    "status": status,
                    "path": record.get("relative_path"),
                    "size": side.get("size"),
                    "sha256": side.get("sha256"),
                    "modified_at": side.get("modified_at"),
                    "snapshot_root": str(snapshot),
                    "source_path": side.get("path"),
                },
                path=str(side.get("path") or ""),
            )
        )
        ctx.advance()
    for comparison in comparisons:
        comparison["records"] = []  # rows.jsonl holds them
    _write_json(ctx.directory / "vsc-compare.json", payload)
    # Counts are exact over every change; only the row listing is capped
    # (deleted -> modified -> added), and a cap hit is stated in Korean.
    change_count = sum(int((c.get("summary") or {}).get("change_count") or 0) for c in comparisons)
    truncated = any((c.get("summary") or {}).get("truncated") for c in comparisons)
    ctx.summary.update(
        {
            "current_root": payload.get("current_root"),
            "snapshot_root": str(snapshot),
            **(payload.get("summary") or {}),
            "change_count": change_count,
            "record_count": len(records),
            "truncated": truncated,
            "truncated_reason": (
                f"변경 {change_count:,}건 중 {len(records):,}건만 행으로 기록했습니다(최대 기록 수 {options.max_records:,}건). "
                "삭제·수정 항목을 먼저 기록하고 추가 항목은 뒤에 둡니다. 건수(deleted/modified/added)는 전체 기준입니다. "
                "모든 행을 보려면 최대 기록 수를 늘리세요."
                if truncated
                else None
            ),
        }
    )


class VscExtractOptions(_Options):
    snapshot_root: str = Field(..., min_length=1)
    status: list[Literal["deleted", "modified", "added"]] = Field(default_factory=lambda: ["deleted", "modified"], min_length=1)
    max_file_count: int = Field(1000, ge=1, le=100_000)
    max_total_bytes: int = Field(2 * GIB, ge=1, le=256 * GIB)
    overwrite: bool = False
    output_dir: str | None = None


# Skipped items listed as rows (the per-reason counts stay exact).
VSC_EXTRACT_MAX_SKIPPED_ROWS = 10_000

EVIDENCE_OUTPUT_MESSAGE = "추출 출력 경로가 증거 경로({what}) 안에 있어 쓸 수 없습니다: {path}"


def reject_output_in_evidence(destination: Path, snapshot: Path, scope: RunScope) -> None:
    """403 when an extract destination lies in evidence: the snapshot, scan/source/stage/input roots.

    A destination under the run output directory is allowed when the evidence
    root merely contains that directory (output kept next to the evidence),
    never when the evidence root sits inside it (a stage dir) or is the snapshot.
    """
    output_forms = _root_forms([scope.output_dir, scope.summary.get("output_dir")])
    in_output = _under_any(destination, output_forms)
    source = scope.source
    evidence_values = [scope.summary.get(key) for key in ("root", "scan_scope_root")]
    evidence_values += [source.get(key) for key in ("analysis_root", "stage_dir", "source_path")]
    evidence_values += allowed_source_roots(scope.summary, job=scope.job)
    # Operator input roots (RAPIDTRIAGE_ANALYSIS_ROOTS) are evidence too.
    evidence_values += extra_analysis_roots(ANALYSIS_ROOTS_ENV)
    evidence = [root for root in _root_forms(evidence_values) if root not in output_forms]
    for root in _root_forms([snapshot]):
        if _under_any(destination, [root]):
            raise HTTPException(status_code=403, detail=EVIDENCE_OUTPUT_MESSAGE.format(what="스냅샷", path=destination))
    for root in evidence:
        if not _under_any(destination, [root]):
            continue
        if in_output and not _under_any(root, output_forms):
            continue  # evidence root holds the run output dir; the destination is inside the latter
        raise HTTPException(
            status_code=403, detail=EVIDENCE_OUTPUT_MESSAGE.format(what="스캔·소스·스테이지·입력 루트", path=destination)
        )


def prepare_vsc_extract(options: VscExtractOptions, scope: RunScope) -> dict[str, object]:
    payload = options.model_dump()
    snapshot = resolve_snapshot_root(options.snapshot_root, scope)
    payload["snapshot_root"] = str(snapshot)
    if options.output_dir:
        destination = scope.resolve_output_path(options.output_dir, label="추출 출력")
        payload["output_dir"] = str(destination)
    else:
        destination = analyses_root(scope.output_dir).resolve()  # default: analyses/<id>/extract
    reject_output_in_evidence(destination, snapshot, scope)
    return payload


def run_vsc_extract(ctx: AnalysisContext) -> None:
    from ...core.vsc import VscCompareError, extract_vsc_changes

    options: VscExtractOptions = ctx.options  # type: ignore[assignment]
    root = ctx.scope.scan_root()
    destination = Path(options.output_dir) if options.output_dir else ctx.directory / "extract"
    ctx.set_total(None, unit="파일", message="스냅샷 변경 파일 복사 중")
    try:
        manifest = extract_vsc_changes(
            root,
            [Path(options.snapshot_root)],
            destination,
            statuses=options.status,
            max_file_count=options.max_file_count,
            max_total_bytes=options.max_total_bytes,
            overwrite=options.overwrite,
            allowed_roots=ctx.scope.input_roots(),
            check_cancel=ctx.check_cancel,
            skip_links=True,
            exclude_dirs=[ctx.scope.output_dir],
            # Select from the complete change set of the chosen statuses (no
            # listing cap); copying is bounded by max_file_count/max_total_bytes.
            max_records=0,
            max_skipped_records=VSC_EXTRACT_MAX_SKIPPED_ROWS,
        )
    except VscCompareError as exc:
        raise AnalysisFailure(f"VSC 추출 실패: {exc}") from exc
    copied = manifest.get("copied") or []
    skipped = manifest.get("skipped") or []
    ctx.set_total(len(copied) + len(skipped))
    for item in copied:
        ctx.write_row(
            ctx.row(
                {
                    "path": item.get("relative_path"),
                    "destination": item.get("destination_path"),
                    "size": item.get("size"),
                    "sha256": item.get("destination_sha256"),
                    "source_sha256": item.get("source_sha256"),
                    "source_path": item.get("source_path"),
                    "status": item.get("status"),
                    "modified_at": item.get("modified_at"),
                    "skipped_reason": None,
                },
                path=str(item.get("destination_path") or ""),
            )
        )
        ctx.advance()
    for item in skipped:
        ctx.write_row(
            ctx.row(
                {
                    "path": item.get("relative_path"),
                    "destination": item.get("destination_path"),
                    "status": item.get("status"),
                    "skipped_reason": item.get("reason"),
                }
            )
        )
        ctx.advance()
    _write_json(ctx.directory / "rapidtriage-vsc-extract.json", manifest)
    summary = manifest.get("summary") if isinstance(manifest.get("summary"), Mapping) else {}
    ctx.summary.update({"evidence_root": manifest.get("evidence_root"), **summary})
    ctx.summary["comparison_summary"] = manifest.get("comparison_summary")
    ctx.summary.update(_extract_truncation(summary, options))


def _extract_truncation(summary: Mapping[str, object], options: VscExtractOptions) -> dict[str, object]:
    """``truncated`` + Korean ``truncated_reason`` when selected changes were not all copied by a cap."""
    reasons = summary.get("skipped_reason_counts") if isinstance(summary.get("skipped_reason_counts"), Mapping) else {}
    by_count = int(reasons.get("max-file-count") or 0)
    by_bytes = int(reasons.get("max-total-bytes") or 0)
    skipped = int(summary.get("skipped_count") or 0)
    listed = int(summary.get("skipped_listed_count") or 0)
    parts: list[str] = []
    if by_count:
        parts.append(f"최대 파일 수({options.max_file_count:,}개) 초과로 {by_count:,}건")
    if by_bytes:
        parts.append(f"최대 총 바이트({options.max_total_bytes / GIB:,.2f} GB) 초과로 {by_bytes:,}건")
    reason = None
    if parts:
        reason = f"선택한 변경 {int(summary.get('selected_count') or 0):,}건 중 " + ", ".join(parts) + "을 복사하지 않았습니다. 상한을 늘려 다시 실행하세요."
    if listed < skipped:
        note = f"건너뛴 항목 {skipped:,}건 중 {listed:,}건만 행으로 기록했습니다(사유별 건수는 summary.skipped_reason_counts)."
        reason = f"{reason} {note}" if reason else note
    return {"truncated": bool(parts) or listed < skipped, "truncated_reason": reason}


# --- NTFS metadata ------------------------------------------------------------------

# Fallback FILE record size when the MFT header does not state one.
MFT_RECORD_SIZE = 1024
MFT_RECORD_SIZES = (1024, 2048, 4096)
MFT_RECORD_SIZE_PROBE_BYTES = 64 * 1024
# parse_mft_record_headers stops after 5000 "FILE" hits (aligned or not), so a
# chunk keeps headroom for in-content "FILE" strings.
MFT_CHUNK_RECORDS = 2048
# Path reconstruction keeps every record's (sequence, name, parent) in memory:
# about 45 bytes + the UTF-8 name per record in ``_NodeView``'s arrays, i.e.
# roughly 500 MB at this many records. A larger $MFT is extracted but not
# parsed (``summary.parse_status = "too_large"``).
MFT_MAX_PARSE_RECORDS = 8_000_000
USN_WINDOW_BYTES = 16 * 1024 * 1024
USN_WINDOW_OVERLAP = 65536
USN_RECORD_LIMIT_PER_WINDOW = 10_000_000
# R3 §3.3: at most this many ``ntfs-timestamp-mismatch`` rows (summary says when capped).
TIMESTAMP_MISMATCH_MAX_ROWS = 2_000_000
# Names an extracted $LogFile may carry next to a raw $MFT input (auto-detected).
LOGFILE_SIBLING_NAMES = ("$LogFile", "LogFile.bin", "LogFile")
# R6 S2: names an extracted $Boot may carry next to a raw $MFT input (auto-detected).
BOOT_SIBLING_NAMES = ("$Boot", "Boot.bin", "$Boot.bin")
VOLUME_INFORMATION_TYPE = "ntfs-volume-information"


def _default_ntfs_extractor(*args, **kwargs):
    from ...core.ntfs_metadata import extract_ntfs_metadata

    return extract_ntfs_metadata(*args, **kwargs)


# Tests replace this hook to mock the Sleuth Kit runner.
NTFS_EXTRACTOR = _default_ntfs_extractor


def _default_boot_fallback(*args, **kwargs):
    from ...core.ntfs_metadata import extract_ntfs_boot_native

    return extract_ntfs_boot_native(*args, **kwargs)


# R6 S2: without Sleuth Kit, the partition boot sector is read natively (raw: stdlib, E01: pyewf).
NTFS_BOOT_FALLBACK = _default_boot_fallback


class NtfsMetaOptions(_Options):
    partition_start_sector: int | None = Field(None, ge=0)
    full_journal: bool = False
    parse: bool = True
    image_path: str | None = None
    # ``image``: extract $MFT/$UsnJrnl with Sleuth Kit; ``mft``: ``image_path``
    # is an already-extracted raw $MFT parsed directly (no Sleuth Kit). Omitted
    # (``None``): detected -- a file whose offset 0 holds a FILE record header
    # with a 1024/2048/4096 allocated size that divides the file size is a $MFT.
    # The stored options always carry the resolved value.
    source: Literal["image", "mft"] | None = None
    # R3 §3.3: $SI/$FN timestamp-mismatch rows and $LogFile transaction rows.
    timestamp_mismatch: bool = True
    logfile: bool = True
    # Already-extracted $LogFile (``source="mft"``); a sibling of the $MFT named
    # ``$LogFile`` / ``LogFile.bin`` is picked up when omitted.
    logfile_path: str | None = None
    # R6 S2: already-extracted $Boot (``source="mft"``); a sibling of the $MFT named
    # ``$Boot`` / ``Boot.bin`` / ``$Boot.bin`` is picked up when omitted.
    boot_path: str | None = None


def raw_mft_record_size(path: Path) -> int | None:
    """Record size when ``path`` looks like a raw $MFT (FILE header at offset 0, size a multiple of it)."""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            head = handle.read(0x20)
    except OSError:
        return None
    if len(head) < 0x20 or head[:4] != b"FILE":
        return None
    allocated = int.from_bytes(head[0x1C:0x20], "little")
    if allocated not in MFT_RECORD_SIZES or size <= 0 or size % allocated:
        return None
    return allocated


def prepare_ntfs_meta(options: NtfsMetaOptions, scope: RunScope) -> dict[str, object]:
    payload = options.model_dump()
    if options.image_path:
        image = scope.resolve_input_path(options.image_path, label="디스크 이미지")
        if not image.is_file():
            raise HTTPException(
                status_code=400,
                detail=f"지정한 image_path가 파일이 아닙니다: {image}. 디스크 이미지(E01/raw) 또는 추출한 $MFT 파일을 지정하세요",
            )
    else:
        image = scope.source_path()
        if image is None or not image.is_file():
            raise HTTPException(
                status_code=400,
                detail=(
                    "NTFS 메타 분석에는 디스크 이미지(E01/raw) 또는 추출한 $MFT 파일이 필요합니다. "
                    f"이 처리 작업의 소스는 파일이 아닙니다: {image}. image_path 옵션으로 파일을 지정하세요"
                ),
            )
    detected = raw_mft_record_size(image) is not None
    if options.source == "mft" and not detected:
        raise HTTPException(
            status_code=400,
            detail=(
                f"$MFT 파일로 읽을 수 없습니다: {image}. 오프셋 0에 FILE 레코드 서명이 없거나 "
                "파일 크기가 레코드 크기(1024/2048/4096바이트)의 배수가 아닙니다"
            ),
        )
    payload["image_path"] = str(image)
    payload["source"] = options.source or ("mft" if detected else "image")
    if options.logfile_path:
        logfile = scope.resolve_input_path(options.logfile_path, label="$LogFile")
        if not logfile.is_file():
            raise HTTPException(status_code=400, detail=f"지정한 logfile_path가 파일이 아닙니다: {logfile}")
        payload["logfile_path"] = str(logfile)
    elif options.logfile and payload["source"] == "mft":
        payload["logfile_path"] = _sibling_logfile(image, scope)
    if options.boot_path:
        boot = scope.resolve_input_path(options.boot_path, label="$Boot")
        if not boot.is_file():
            raise HTTPException(status_code=400, detail=f"지정한 boot_path가 파일이 아닙니다: {boot}")
        payload["boot_path"] = str(boot)
    elif payload["source"] == "mft":
        payload["boot_path"] = _sibling_logfile(image, scope, names=BOOT_SIBLING_NAMES, label="$Boot")
    return payload


def _sibling_boot_check(boot_path: Path, mft_path: Path) -> tuple[str, str]:
    """``(verdict, reason)`` of ``boot_path`` against the raw ``$MFT`` ``mft_path``
    (``core.ntfs_unalloc.boot_mft_consistency``; ``"mismatch"`` = skip the $Boot)."""
    from ...core.ntfs_unalloc import boot_mft_consistency

    record_size = raw_mft_record_size(mft_path)
    if record_size is None:
        return "unverified", "$MFT 레코드 크기를 읽지 못해 $Boot와 같은 볼륨인지 확인하지 못했습니다"
    try:
        with boot_path.open("rb") as handle:
            boot = handle.read(512)
        with mft_path.open("rb") as handle:
            head = handle.read(record_size)
    except OSError as exc:
        return "mismatch", f"$Boot·$MFT를 읽지 못했습니다: {exc}"
    return boot_mft_consistency(boot, head, record_size)


def _sibling_logfile(
    mft: Path, scope: RunScope, *, names: tuple[str, ...] = LOGFILE_SIBLING_NAMES, label: str = "$LogFile"
) -> str | None:
    """An extracted $LogFile (or ``names``: $Boot) next to a raw $MFT input (same allowed roots), else ``None``."""
    for name in names:
        candidate = mft.parent / name
        if not candidate.is_file():
            continue
        try:
            return str(scope.resolve_input_path(str(candidate), label=label))
        except HTTPException:
            return None
    return None


_MISSING = -1


class _NodeView(Mapping):
    """``resolve_mft_bounded_path`` node mapping over parallel arrays indexed by record number.

    Records are dense (number = offset // record size), so per record this
    keeps three ``int64`` (sequence, parent, parent sequence), a name offset
    and length into one UTF-8 ``bytearray`` and a namespace code -- no per-node
    dict or tuple. ``-1`` marks an absent record / missing reference.
    """

    def __init__(self) -> None:
        self._sequence = array("q")
        self._parent = array("q")
        self._parent_sequence = array("q")
        self._name_start = array("q")
        self._name_length = array("H")
        self._namespace = bytearray()
        self._in_use = bytearray()
        self._names = bytearray()
        self._namespaces: list[str] = []
        self._namespace_codes: dict[str, int] = {}
        self._count = 0

    def add(
        self, number: int, *, sequence: int, name: str, parent: object, parent_sequence: object, namespace: str, in_use: bool = True
    ) -> None:
        if number < 0:
            return
        grow = number + 1 - len(self._sequence)
        if grow > 0:
            fill = [_MISSING] * grow
            for column in (self._sequence, self._parent, self._parent_sequence, self._name_start):
                column.extend(fill)
            self._name_length.extend([0] * grow)
            self._namespace.extend(b"\x00" * grow)
            self._in_use.extend(b"\x00" * grow)
        if self._sequence[number] == _MISSING:
            self._count += 1
        encoded = name.encode("utf-8")[:65535]
        self._sequence[number] = max(0, int(sequence))
        self._parent[number] = int(parent) if isinstance(parent, int) and parent >= 0 else _MISSING
        self._parent_sequence[number] = (
            int(parent_sequence) if isinstance(parent_sequence, int) and parent_sequence >= 0 else _MISSING
        )
        self._name_start[number] = len(self._names)
        self._name_length[number] = len(encoded)
        self._names.extend(encoded)
        code = self._namespace_codes.get(namespace)
        if code is None and len(self._namespaces) < 255:
            self._namespaces.append(namespace)
            code = self._namespace_codes[namespace] = len(self._namespaces)
        self._namespace[number] = code or 0
        self._in_use[number] = in_use

    def holds(self, number: int, sequence: object) -> bool:
        """Whether record ``number`` still describes the file a reference with ``sequence`` names."""
        if number not in self:
            return False
        if not sequence:
            return True
        # WHY: NTFS raises a record's sequence number when its file is deleted, so a free record one past the
        # reference still describes that deleted folder; any other difference is a later owner of the record.
        return self._sequence[number] == sequence or (not self._in_use[number] and self._sequence[number] == int(sequence) + 1)

    def __contains__(self, key: object) -> bool:
        return isinstance(key, int) and 0 <= key < len(self._sequence) and self._sequence[key] != _MISSING

    def __getitem__(self, key: int) -> dict[str, object]:
        if key not in self:
            raise KeyError(key)
        start = self._name_start[key]
        parent = self._parent[key]
        parent_sequence = self._parent_sequence[key]
        code = self._namespace[key]
        return {
            "record_number": key,
            "sequence_number": self._sequence[key],
            "name": bytes(self._names[start : start + self._name_length[key]]).decode("utf-8", "replace"),
            "parent_record_number": "" if parent == _MISSING else parent,
            "parent_sequence_number": "" if parent_sequence == _MISSING else parent_sequence,
            "namespace": self._namespaces[code - 1] if code else "",
        }

    def __iter__(self) -> Iterator[int]:
        return (number for number, sequence in enumerate(self._sequence) if sequence != _MISSING)

    def __len__(self) -> int:
        return self._count


def mft_record_size(mft_path: Path) -> int:
    """FILE record size from the first aligned record header (allocated size at 0x1C), else 1024."""
    with mft_path.open("rb") as handle:
        head = handle.read(MFT_RECORD_SIZE_PROBE_BYTES)
    offset = head.find(b"FILE")
    while 0 <= offset and offset + 0x20 <= len(head):
        if offset % 512 == 0:
            allocated = int.from_bytes(head[offset + 0x1C : offset + 0x20], "little")
            if allocated in MFT_RECORD_SIZES and offset % allocated == 0:
                return allocated
        offset = head.find(b"FILE", offset + 1)
    return MFT_RECORD_SIZE


def _mft_data_size(record: Mapping[str, object]) -> int | None:
    """Size of the unnamed ``$DATA`` stream this record holds, else ``None``.

    WHY: NTFS refreshes the size in ``$FILE_NAME`` only on create and rename, so it is not the file's size, and a
    named ``$DATA`` attribute is an alternate stream. A stream described only in an extension record is unknown here.
    """
    for item in record.get("attributes") or ():
        if not isinstance(item, Mapping) or item.get("attribute_type") != 0x80 or item.get("name"):
            continue
        if not item.get("nonresident"):
            return int(item["resident_metadata"]["value_length"])
        if item["nonresident_metadata"]["lowest_vcn"] == 0:
            return int(item["nonresident_metadata"]["real_size"])
    return None


def _mft_chunk_records(engine: Any, blob: bytes, record_size: int, base: int = 0) -> Iterator[tuple[int, Mapping[str, object]]]:
    """``(byte offset, record)`` of every record header in ``blob``."""
    from ...artifacts.windows.filesystem import MFT_RECORD_SCAN_LIMIT

    parsed = engine.parse_mft_record_headers(blob)
    if len(parsed) >= MFT_RECORD_SCAN_LIMIT and len(blob) > record_size:
        # WHY: file content repeating "FILE" uses up the parser's hit limit and the rest of the MFT chunk was lost.
        half = max(1, len(blob) // record_size // 2) * record_size
        yield from _mft_chunk_records(engine, blob[:half], record_size, base)
        yield from _mft_chunk_records(engine, blob[half:], record_size, base + half)
        return
    for record in parsed:
        offset = int(record.get("record_offset") or 0)
        if offset % record_size == 0:  # WHY: any other "FILE" is record content, not a record header of the MFT format
            yield base + offset, record


def mismatch_reference_time(image: Path) -> tuple[dt.datetime, str]:
    """Reference of the ``future_time`` reason: the acquisition time when known.

    No time on the volume can be later than the image (or extracted $MFT) file that holds it, so
    its modification time is used (``image-mtime``) when it is not in the future; otherwise the
    analysis start (``analysis-start``).
    """
    now = dt.datetime.now(dt.timezone.utc)
    try:
        acquired = dt.datetime.fromtimestamp(image.stat().st_mtime, dt.timezone.utc)
    except (OSError, OverflowError, ValueError):
        return now, "analysis-start"
    if acquired <= now:
        return acquired, "image-mtime"
    return now, "analysis-start"


def parse_mft_file(
    ctx: AnalysisContext,
    mft_path: Path,
    nodes: _NodeView,
    record_size: int,
    *,
    mismatch_reference: dt.datetime | None = None,
) -> dict[str, object]:
    """Parse ``MFT.bin`` chunk by chunk into rows (paths via the bounded parent cache).

    With ``mismatch_reference`` (the analysis start), every MFT row whose $SI/$FN
    times disagree is followed by an ``ntfs-timestamp-mismatch`` row
    (``core.ntfs_timestamps``) that points back at it (``mft_row_index``).
    """
    from ...artifacts.windows.filesystem import (
        mft_preferred_file_name_entry,
        resolve_mft_bounded_path,
    )
    from ...core.ntfs_native import resolve_ntfs_engine

    # Reads no Python-only field (tests/test_rapid_ntfs_parity.py audits every key read).
    engine = resolve_ntfs_engine()

    staging = ctx.directory / "mft-records.staging.jsonl"
    record_count = 0
    with mft_path.open("rb") as handle, staging.open("w", encoding="utf-8") as out:
        base = 0
        while True:
            ctx.check_cancel()
            blob = handle.read(MFT_CHUNK_RECORDS * record_size)
            if not blob:
                break
            for offset, record in _mft_chunk_records(engine, blob, record_size):
                number = (base + offset) // record_size
                file_name = mft_preferred_file_name_entry(record)
                parent = file_name.get("parent_reference") if isinstance(file_name.get("parent_reference"), Mapping) else {}
                name = str(file_name.get("file_name") or "")
                nodes.add(
                    number,
                    sequence=int(record.get("sequence_number") or 0),
                    name=name,
                    parent=parent.get("record_number", ""),
                    parent_sequence=parent.get("sequence_number", ""),
                    namespace=str(file_name.get("namespace") or ""),
                    in_use=bool(record.get("in_use")),
                )
                si = record.get("standard_information") if isinstance(record.get("standard_information"), Mapping) else {}
                si_times = si.get("timestamps") if isinstance(si.get("timestamps"), Mapping) else {}
                fn_times = file_name.get("timestamps") if isinstance(file_name.get("timestamps"), Mapping) else {}
                out.write(
                    json.dumps(
                        {
                            "entry_number": number,
                            "sequence_number": record.get("sequence_number"),
                            "in_use": bool(record.get("in_use")),
                            "directory": bool(record.get("directory")),
                            # Unnamed records (no $FILE_NAME: extension/unused records) carry
                            # name null; the console titles them by entry_number + in_use.
                            "name": name or None,
                            "parent_entry_number": parent.get("record_number"),
                            "size": _mft_data_size(record),
                            "created_at": si_times.get("created_at") or fn_times.get("created_at"),
                            "modified_at": si_times.get("modified_at") or fn_times.get("modified_at"),
                            "mft_modified_at": si_times.get("mft_modified_at") or fn_times.get("mft_modified_at"),
                            "accessed_at": si_times.get("accessed_at") or fn_times.get("accessed_at"),
                            # $STANDARD_INFORMATION and $FILE_NAME times kept apart
                            # (the merged fields above prefer $SI and fall back to $FN).
                            "si_created_at": si_times.get("created_at"),
                            "si_modified_at": si_times.get("modified_at"),
                            "si_mft_modified_at": si_times.get("mft_modified_at"),
                            "si_accessed_at": si_times.get("accessed_at"),
                            "fn_created_at": fn_times.get("created_at"),
                            "fn_modified_at": fn_times.get("modified_at"),
                            "fn_mft_modified_at": fn_times.get("mft_modified_at"),
                            "fn_accessed_at": fn_times.get("accessed_at"),
                            "file_attributes": si.get("file_attributes") if si else file_name.get("file_attributes"),
                            "attributes": list(si.get("file_attribute_names") or [])
                            if si
                            else list(file_name.get("file_attribute_names") or []),
                            "record_offset": base + offset,
                            "flags": record.get("flags"),
                            "validation_status": record.get("validation_status"),
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                record_count += 1
            chunk_records = len(blob) // record_size
            base += len(blob)
            ctx.advance(chunk_records, message=f"MFT 파싱 · 레코드 {record_count:,}개")
    ctx.set_message("MFT 경로 재구성 중")
    status_counts: Counter[str] = Counter()
    in_use = 0
    mismatch_reasons: Counter[str] = Counter()
    mismatch_reasons_all: Counter[str] = Counter()
    mismatch_rows = 0
    mismatch_total = 0
    mismatch_in_use = 0
    mismatch_deleted = 0
    mismatch_capped = False
    si_before_fn_seconds = si_before_fn_threshold()
    with staging.open("r", encoding="utf-8") as handle:
        for index, line in enumerate(handle):
            if index % 4096 == 0:
                ctx.check_cancel()
            details = json.loads(line)
            resolved = resolve_mft_bounded_path(int(details["entry_number"]), nodes)
            path = str(resolved.get("path") or details.get("name") or "")
            status_counts[str(resolved.get("status") or "")] += 1
            parent_path = path.rsplit("\\", 1)[0] if "\\" in path.strip("\\") else "\\"
            details.update({"source": "mft", "path": path, "parent_path": parent_path, "path_status": resolved.get("status")})
            in_use += 1 if details.get("in_use") else 0
            mft_row_index = ctx.rows_written
            ctx.write_row(ctx.row(details, path=path))
            if mismatch_reference is None:
                continue
            mismatch = timestamp_mismatch_row(
                details, reference=mismatch_reference, mft_row_index=mft_row_index, si_before_fn_seconds=si_before_fn_seconds
            )
            if mismatch is None:
                continue
            mismatch_total += 1
            mismatch_reasons_all.update(mismatch["reasons"])  # type: ignore[arg-type]
            if mismatch_rows >= TIMESTAMP_MISMATCH_MAX_ROWS:
                mismatch_capped = True
                continue
            mismatch_reasons.update(mismatch["reasons"])  # type: ignore[arg-type]
            mismatch_rows += 1
            # Same rule as the in_use=true/false row filter: only a boolean counts; a row
            # without one is reported apart (never as deleted).
            if mismatch.get("in_use") is True:
                mismatch_in_use += 1
            elif mismatch.get("in_use") is False:
                mismatch_deleted += 1
            ctx.write_row(ctx.row(mismatch, path=path, artifact_type=TIMESTAMP_MISMATCH_TYPE))
    staging.unlink(missing_ok=True)
    result: dict[str, object] = {
        "mft_record_size": record_size,
        "mft_record_count": record_count,
        "mft_in_use_count": in_use,
        "mft_deleted_count": record_count - in_use,
        "path_status_counts": dict(status_counts),
        **engine.provenance("mft"),
    }
    if mismatch_reference is not None:
        result.update(
            {
                "timestamp_mismatch_status": "parsed",
                "timestamp_mismatch_count": mismatch_rows,
                # Rows of in-use / deleted MFT records (the tree's default node shows in-use only).
                "timestamp_mismatch_in_use_count": mismatch_in_use,
                "timestamp_mismatch_deleted_count": mismatch_deleted,
                "timestamp_mismatch_in_use_unknown_count": mismatch_rows - mismatch_in_use - mismatch_deleted,
                # Reasons of the rows written (consistent with timestamp_mismatch_count) and of every
                # mismatching record, including those past the row cap.
                "timestamp_mismatch_reason_counts": dict(mismatch_reasons),
                "timestamp_mismatch_reason_counts_all": dict(mismatch_reasons_all),
                "timestamp_mismatch_total_count": mismatch_total,
                "timestamp_mismatch_capped": mismatch_capped,
                "timestamp_mismatch_si_before_fn_seconds": si_before_fn_seconds,
                "timestamp_mismatch_reference_time": mismatch_reference.isoformat(),
            }
        )
    return result


def parse_usn_file(ctx: AnalysisContext, journal_path: Path, nodes: _NodeView) -> dict[str, object]:
    from ...artifacts.windows.filesystem import resolve_mft_bounded_path
    from ...core.ntfs_native import resolve_ntfs_engine

    # Reads no Python-only field (tests/test_rapid_ntfs_parity.py audits every key read).
    engine = resolve_ntfs_engine()

    size = journal_path.stat().st_size
    parent_paths: dict[int, str] = {}
    count = 0
    position = 0
    with journal_path.open("rb") as handle:
        while position < size:
            ctx.check_cancel()
            handle.seek(position)
            blob = handle.read(USN_WINDOW_BYTES + USN_WINDOW_OVERLAP)
            if len(blob) < 60:
                break
            last_window = position + len(blob) >= size
            scan = engine.parse_usn_record_scan(
                blob,
                record_limit=USN_RECORD_LIMIT_PER_WINDOW,
                max_scan_bytes=None if last_window else USN_WINDOW_BYTES,
            )
            records = scan.get("records") or []
            for record in records:
                file_ref = record.get("file_reference_number_decoded") or {}
                parent_ref = record.get("parent_file_reference_number_decoded") or {}
                parent_number = parent_ref.get("record_number") if isinstance(parent_ref, Mapping) else None
                parent_sequence = parent_ref.get("sequence_number") if isinstance(parent_ref, Mapping) else None
                parent_path = ""
                if isinstance(parent_number, int) and nodes.holds(parent_number, parent_sequence):
                    if parent_number not in parent_paths:
                        parent_paths[parent_number] = str(resolve_mft_bounded_path(parent_number, nodes).get("path") or "")
                    parent_path = parent_paths[parent_number]
                file_name = str(record.get("file_name") or "")
                path = f"{parent_path.rstrip(chr(92))}\\{file_name}" if parent_path else file_name
                ctx.write_row(
                    ctx.row(
                        {
                            "source": "usn",
                            "usn": record.get("usn"),
                            "reason": record.get("reason"),
                            "reason_flags": record.get("reason_flags"),
                            "file_name": file_name,
                            "timestamp": record.get("timestamp"),
                            "entry_number": file_ref.get("record_number") if isinstance(file_ref, Mapping) else None,
                            "parent_entry_number": parent_number,
                            "parent_sequence_number": parent_sequence,
                            "parent_path": parent_path or None,
                            "parent_path_status": "resolved" if parent_path else (
                                "parent-record-reused" if isinstance(parent_number, int) and parent_number in nodes else "parent-not-in-mft"
                            ),
                            "path": path,
                            "file_attributes": record.get("file_attribute_names"),
                            "record_offset": position + int(record.get("record_offset") or 0),
                            "validation_status": record.get("validation_status"),
                        },
                        path=path,
                    )
                )
            count += len(records)
            ctx.extend(len(records), message=f"USN 파싱 · 레코드 {count:,}개")
            if last_window:
                break
            position += max(int(scan.get("last_scanned_offset") or 0), 1)
    return {"usn_record_count": count, "usn_scanned_bytes": size, **engine.provenance("usn")}


def ntfs_cluster_size(
    image: Path | None,
    partition: Mapping[str, object] | None,
    siblings: list[Path],
    *,
    sibling_boot: bool = True,
    boot_files: Sequence[Path] = (),
) -> int | None:
    """Volume cluster size from the NTFS boot sector: the partition start of a raw image, the
    ``boot_files`` (an extracted ``$Boot`` already checked), or -- with ``sibling_boot`` -- a
    ``$Boot`` next to the $MFT/$LogFile; ``None`` when none is readable (EWF images)."""
    from ...core.ntfs_logfile import boot_sector_cluster_size
    from ...core.ntfs_metadata import image_is_ewf

    candidates: list[tuple[Path, int]] = []
    if image is not None and isinstance(partition, Mapping) and partition.get("start_sector") is not None:
        try:
            if not image_is_ewf(image):
                offset = partition.get("byte_offset")
                # byte_offset (when known) keeps 4Kn partitions right; start_sector counts 512-byte sectors.
                byte_offset = int(offset) if offset is not None else int(partition["start_sector"]) * 512  # type: ignore[call-overload]
                candidates.append((image, byte_offset))
        except (TypeError, ValueError):
            pass
    candidates.extend((path, 0) for path in boot_files)
    if sibling_boot:
        for folder in {path.parent for path in siblings}:
            candidates.extend((folder / name, 0) for name in BOOT_SIBLING_NAMES)
    for path, offset in candidates:
        try:
            with path.open("rb") as handle:
                handle.seek(offset)
                size = boot_sector_cluster_size(handle.read(512))
        except OSError:
            continue
        if size:
            return size
    return None


def parse_logfile(
    ctx: AnalysisContext, logfile_path: Path, *, mft_record_size: int, cluster_size: int | None = None
) -> dict[str, object]:
    """``$LogFile`` -> ``ntfs-logfile-transaction`` rows (``core.ntfs_logfile``; corrupt pages isolated)."""
    scan = LogFileScan()
    count = 0
    ctx.set_message("$LogFile 파싱 중")
    try:
        for row in iter_logfile_rows(
            logfile_path, cluster_size=cluster_size, mft_record_size=mft_record_size, scan=scan,
            check_cancel=ctx.check_cancel,
        ):
            name = row.get("file_name")
            ctx.write_row(ctx.row(row, path=str(name) if name else None, artifact_type=LOGFILE_TRANSACTION_TYPE))
            count += 1
            if count % 50_000 == 0:
                ctx.extend(50_000, message=f"$LogFile 파싱 · 레코드 {count:,}개")
    except OSError as exc:
        return {"logfile_status": "failed", "logfile_error": f"$LogFile을 읽을 수 없습니다: {exc}", "logfile_path": str(logfile_path)}
    ctx.extend(count % 50_000, message=f"$LogFile 파싱 · 레코드 {count:,}개")
    return {
        "logfile_status": "parsed",
        "logfile_path": str(logfile_path),
        "logfile_transaction_count": count,
        **scan.summary(),
    }


def _ntfs_source_counts(summary: Mapping[str, object]) -> Counter[str]:
    """Rows per ``details.source`` (tree sub-node counts: 타임스탬프 불일치, $LogFile 트랜잭션)."""
    counts: Counter[str] = Counter()
    for source, key in (
        ("mft", "mft_record_count"),
        ("usn", "usn_record_count"),
        ("timestamp-mismatch", "timestamp_mismatch_count"),
        ("logfile-transaction", "logfile_transaction_count"),
        ("volume-information", "volume_information_count"),
    ):
        value = summary.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            counts[source] = value
    return counts


def _ntfs_source_in_use_counts(summary: Mapping[str, object]) -> dict[str, int]:
    """``<source>:in-use`` / ``<source>:deleted`` rows (타임스탬프 불일치 defaults to in-use records)."""
    counts: dict[str, int] = {}
    for key, summary_key in (
        ("timestamp-mismatch:in-use", "timestamp_mismatch_in_use_count"),
        ("timestamp-mismatch:deleted", "timestamp_mismatch_deleted_count"),
        ("timestamp-mismatch:unknown", "timestamp_mismatch_in_use_unknown_count"),
    ):
        value = summary.get(summary_key)
        if isinstance(value, int) and not isinstance(value, bool) and (value or not key.endswith(":unknown")):
            counts[key] = value  # rows without a boolean in_use are listed only when there are some
    return counts


# ``details.source`` values of ntfs-meta rows and the summary key of their row ranges.
ROW_SOURCE_NAMES = ("mft", "usn", "timestamp-mismatch", "logfile-transaction", "volume-information")
SOURCE_ROW_RANGES_KEY = "source_row_ranges"


def _native_boot_manifest(ctx: AnalysisContext, image: Path, options: NtfsMetaOptions, tool_message: str) -> Mapping[str, object]:
    """R6 S2 fallback without Sleuth Kit: only ``$Boot`` (the partition boot sector) read natively,
    so the volume serial still reaches an ``ntfs-volume-information`` row; else the Sleuth Kit failure."""
    from ...core.e01_native import NativeImageError

    ctx.set_message("Sleuth Kit이 없어 파티션 부트 섹터만 직접 읽습니다")
    try:
        return NTFS_BOOT_FALLBACK(image, ctx.directory / "ntfs", partition_start_sector=options.partition_start_sector)
    except (NativeImageError, OSError) as exc:
        raise AnalysisFailure(f"NTFS 메타 추출 실패: {tool_message} (부트 섹터 직접 읽기도 실패: {exc})") from exc


def write_volume_information_row(ctx: AnalysisContext, outputs: Mapping[str, object]) -> None:
    """One ``ntfs-volume-information`` row from ``outputs.boot`` (VBR) and ``outputs.mft`` (record 3 =
    ``$Volume``) when either decodes; the volume serial (``%08X`` like LNK), cluster size and label
    also go to the summary, with the row's ``source_row_ranges`` entry and ``source_counts``
    (``source=volume-information`` filter / tree count). Never fails the analysis."""
    start = (ctx.rows_written, ctx.rows_bytes_written)
    _write_volume_information_row(ctx, outputs)
    end = (ctx.rows_written, ctx.rows_bytes_written)
    ranges = ctx.summary.get(SOURCE_ROW_RANGES_KEY)
    ranges = dict(ranges) if isinstance(ranges, Mapping) else {}
    ranges["volume-information"] = {"start": start[0], "end": end[0], "start_byte": start[1], "end_byte": end[1]}
    ctx.summary[SOURCE_ROW_RANGES_KEY] = ranges
    counts = ctx.summary.get("source_counts")
    counts = dict(counts) if isinstance(counts, Mapping) else {}
    counts["volume-information"] = end[0] - start[0]
    ctx.summary["source_counts"] = counts


def _write_volume_information_row(ctx: AnalysisContext, outputs: Mapping[str, object]) -> None:
    from ...core.ntfs_volume import read_volume_information, volume_information_decoded

    def entry_path(name: str) -> Path | None:
        entry = outputs.get(name)
        if isinstance(entry, Mapping) and entry.get("path"):
            path = Path(str(entry["path"]))
            return path if path.is_file() else None
        return None

    boot_path, mft_path = entry_path("boot"), entry_path("mft")
    if boot_path is None and mft_path is None:
        ctx.summary["volume_information_status"] = "absent"
        return
    fields = read_volume_information(boot_path, mft_path)
    if not volume_information_decoded(fields):
        ctx.summary["volume_information_status"] = "not-decoded"
        return
    primary = boot_path or mft_path
    ctx.write_row(
        ctx.row(
            {
                "source": "volume-information",
                "source_path": str(primary),
                "boot_source_path": str(boot_path) if boot_path else "",
                "mft_source_path": str(mft_path) if mft_path else "",
                "volume_record_number": 3 if mft_path is not None else None,
                **fields,
                "label": "NTFS 볼륨 정보",
                "evidence_note": "볼륨 일련번호(VSN)는 LNK·Prefetch·이벤트 1006의 볼륨 시리얼과 같은 값(하위 4바이트)입니다. 8바이트 전체는 volume_serial_number_64.",
                "raw_preview": f"{fields.get('volume_label') or '-'} VSN {fields.get('volume_serial_display') or '-'} NTFS {fields.get('ntfs_version') or '-'}",
                **({"risk_flags": ["ntfs-volume-dirty"]} if fields.get("volume_dirty") else {}),
            },
            path=str(primary),
            artifact_type=VOLUME_INFORMATION_TYPE,
        )
    )
    ctx.summary.update(
        {
            "volume_information_status": "parsed",
            "volume_information_count": 1,
            "volume_serial_number": fields.get("volume_serial_number"),
            "volume_serial_number_64": fields.get("volume_serial_number_64"),
            "cluster_size": fields.get("cluster_size"),
            "volume_label": fields.get("volume_label"),
        }
    )


def run_ntfs_meta(ctx: AnalysisContext) -> None:
    from ...core.ntfs_metadata import NTFSMetadataError

    options: NtfsMetaOptions = ctx.options  # type: ignore[assignment]
    image = Path(str(options.image_path))
    ctx.summary["image"] = str(image)
    ctx.summary["source"] = options.source or "image"
    if options.source == "mft":
        # Already-extracted raw $MFT: parsed in place, no Sleuth Kit and no copy.
        ctx.set_total(2, unit="단계·레코드", message="추출한 $MFT 파일을 바로 파싱합니다")
        try:
            size = image.stat().st_size
        except OSError as exc:
            raise AnalysisFailure(f"$MFT 파일을 읽을 수 없습니다: {exc}") from exc
        manifest: Mapping[str, object] = {
            "extraction_status": "not-needed-raw-mft",
            "partition": None,
            "skipped": [],
            "outputs": {"mft": {"path": str(image), "size_bytes": size, "sha256": None, "extraction_mode": "raw-mft-input"}},
            "manifest_path": None,
        }
        verdict, boot_reason = _sibling_boot_check(Path(str(options.boot_path)), image) if options.boot_path else ("", "")
        if options.boot_path and verdict == "mismatch":
            # R6 S2 review: a $Boot of another volume is skipped with the reason, never used.
            manifest["skipped"].append({"target": "boot", "reason": f"{boot_reason}: {options.boot_path}"})  # type: ignore[attr-defined]
        elif options.boot_path:
            boot = Path(str(options.boot_path))
            manifest["outputs"]["boot"] = {  # type: ignore[index]
                "path": str(boot), "size_bytes": boot.stat().st_size if boot.is_file() else None,
                "sha256": None, "extraction_mode": "sibling-boot-input",
            }
            ctx.summary["boot_volume_check"] = verdict
            if boot_reason:
                ctx.summary["boot_volume_check_note"] = boot_reason
        else:
            manifest["skipped"].append({"target": "boot", "reason": "$MFT 옆에 $Boot 파일이 없습니다"})  # type: ignore[attr-defined]
    else:
        ctx.set_total(2, unit="단계·레코드", message="Sleuth Kit으로 $MFT·$UsnJrnl 추출 중")
        try:
            manifest = NTFS_EXTRACTOR(
                image,
                ctx.directory / "ntfs",
                partition_start_sector=options.partition_start_sector,
                sparse_journal=not options.full_journal,
            )
        except NTFSMetadataError as exc:
            message = str(exc)
            if not message.startswith("missing Sleuth Kit tools"):
                raise AnalysisFailure(f"NTFS 메타 추출 실패: {message}") from exc
            message = f"Sleuth Kit 도구가 없습니다({message.split(':', 1)[-1].strip()}). mmls·fls·icat를 PATH에 설치하세요"
            manifest = _native_boot_manifest(ctx, image, options, message)
        except OSError as exc:
            raise AnalysisFailure(f"NTFS 메타 추출 실패: {exc}") from exc
    outputs = manifest.get("outputs") if isinstance(manifest.get("outputs"), Mapping) else {}
    ctx.summary.update(
        {
            "extraction_status": manifest.get("extraction_status"),
            "partition": manifest.get("partition"),
            "skipped": manifest.get("skipped"),
            "outputs": {
                name: {key: entry.get(key) for key in ("path", "size_bytes", "sha256", "extraction_mode")}
                for name, entry in outputs.items()
                if isinstance(entry, Mapping)
            },
            "manifest_path": manifest.get("manifest_path"),
            "filesystem": "NTFS",
        }
    )
    ctx.advance(2, message="추출 생략(추출한 $MFT 입력)" if options.source == "mft" else "추출 완료")
    ctx.check_cancel()
    if not options.parse:
        write_volume_information_row(ctx, outputs)
        return
    nodes = _NodeView()
    mft = outputs.get("mft") if isinstance(outputs.get("mft"), Mapping) else None
    ctx.summary["parse_status"] = "parsed"
    ranges: dict[str, dict[str, int]] = {}

    def here() -> tuple[int, int]:
        return ctx.rows_written, ctx.rows_bytes_written

    def mark(sources: tuple[str, ...], start: tuple[int, int]) -> None:
        """Rows of ``sources`` lie in ``[start, rows_written)`` (record index and byte offset):
        the analysis-row ``source=`` filter pages from these ranges instead of scanning every row."""
        end = here()
        for source in sources:
            ranges[source] = {"start": start[0], "end": end[0], "start_byte": start[1], "end_byte": end[1]}

    if mft and mft.get("path"):
        mft_path = Path(str(mft["path"]))
        record_size = mft_record_size(mft_path)
        estimated = mft_path.stat().st_size // record_size
        if estimated > MFT_MAX_PARSE_RECORDS:
            ctx.summary.update(
                {
                    "parse_status": "too_large",
                    "mft_record_size": record_size,
                    "parse_skipped_reason": (
                        f"$MFT 레코드 {estimated:,}개가 파싱 한도({MFT_MAX_PARSE_RECORDS:,}개)를 넘어 "
                        "MFT 행을 만들지 않았습니다(추출 파일은 보존됨)"
                    ),
                }
            )
        else:
            ctx.set_total(2 + estimated, message="MFT 파싱 중")
            mft_start = here()
            reference, basis = mismatch_reference_time(image) if options.timestamp_mismatch else (None, "")
            ctx.summary.update(parse_mft_file(ctx, mft_path, nodes, record_size, mismatch_reference=reference))
            mark(("mft", "timestamp-mismatch"), mft_start)
            if reference is not None:
                ctx.summary["timestamp_mismatch_reference_basis"] = basis
            if reference is None:
                ctx.summary["timestamp_mismatch_status"] = "disabled"
    if "timestamp_mismatch_status" not in ctx.summary:
        ctx.summary["timestamp_mismatch_status"] = "no-mft" if ctx.summary["parse_status"] == "parsed" else "too-large"
    journal = outputs.get("usn_journal") if isinstance(outputs.get("usn_journal"), Mapping) else None
    if journal and journal.get("path"):
        usn_start = here()
        ctx.summary.update(parse_usn_file(ctx, Path(str(journal["path"])), nodes))
        mark(("usn",), usn_start)
    logfile = outputs.get("logfile") if isinstance(outputs.get("logfile"), Mapping) else None
    logfile_path = (logfile or {}).get("path") or options.logfile_path
    if not options.logfile:
        ctx.summary["logfile_status"] = "disabled"
    elif logfile_path:
        mft_size = int(ctx.summary.get("mft_record_size") or MFT_RECORD_SIZE)
        siblings = [Path(str(logfile_path))] + ([Path(str(mft["path"]))] if mft and mft.get("path") else [])
        boot = outputs.get("boot") if isinstance(outputs.get("boot"), Mapping) else None
        boot_files = [Path(str(boot["path"]))] if boot and boot.get("path") else []
        cluster = ntfs_cluster_size(
            image if options.source != "mft" else None,
            manifest.get("partition") if isinstance(manifest.get("partition"), Mapping) else None,
            siblings,
            # source="mft": only the $Boot that passed the same-volume check is used.
            sibling_boot=options.source != "mft",
            boot_files=boot_files,
        )
        logfile_start = here()
        ctx.summary.update(parse_logfile(ctx, Path(str(logfile_path)), mft_record_size=mft_size, cluster_size=cluster))
        mark(("logfile-transaction",), logfile_start)
    else:
        ctx.summary["logfile_status"] = "absent"
    for source in ROW_SOURCE_NAMES:
        # A source with no stage this run has an empty range (its filter pages nothing, at once).
        ranges.setdefault(source, {"start": 0, "end": 0, "start_byte": 0, "end_byte": 0})
    ctx.summary[SOURCE_ROW_RANGES_KEY] = ranges
    # R6 S2: the volume row is written last so the recorded source ranges stay as they were.
    write_volume_information_row(ctx, outputs)
    ctx.summary["source_counts"] = dict(_ntfs_source_counts(ctx.summary))
    ctx.summary["source_in_use_counts"] = _ntfs_source_in_use_counts(ctx.summary)
    ctx.summary["limitation"] = (
        "경로는 MFT 부모 참조로 재구성한 후보입니다(경로 상태 path_status 참고). "
        "USN 오프셋은 희소 구간을 뺀 추출 파일 기준일 수 있습니다."
    )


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

    WHY: results copied from an earlier batch must not use up the limit, or the images after the first
    ``limit`` could never be read; ``more`` says some are left.
    """
    from ...core.search import IMAGE_EXTS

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
    from ...artifacts.media import opencv_decode_refusal
    from ...core.image_io import imread_unicode_safe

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
    if text and os.path.isabs(text):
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


def _same_ocr_languages(stored: object, wanted: str | None) -> bool:
    # WHY: tesseract reads only the scripts of its languages; an English pass over a Korean evidence image is not its Korean text.
    return not wanted or not stored or set(str(stored).split("+")) == set(wanted.split("+"))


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


# --- memory import --------------------------------------------------------------------


class MemoryImportOptions(_Options):
    volatility_output_dir: str = Field(..., min_length=1)


def prepare_memory_import(options: MemoryImportOptions, scope: RunScope) -> dict[str, object]:
    directory = scope.resolve_input_path(options.volatility_output_dir, label="Volatility 출력 디렉터리")
    if not directory.is_dir():
        raise HTTPException(status_code=400, detail=f"Volatility 출력 디렉터리가 아닙니다: {directory}")
    return {"volatility_output_dir": str(directory)}


def run_memory_import(ctx: AnalysisContext) -> None:
    from ...artifacts.memory import MemoryVolatilityProvider

    options: MemoryImportOptions = ctx.options  # type: ignore[assignment]
    directory = Path(options.volatility_output_dir)
    walk_stats = WalkStats()
    # Links are never followed (a junction could point outside the allowed roots or loop).
    files = sorted(iter_evidence_files(ctx, directory, walk_stats), key=lambda item: str(item).lower())
    ctx.set_total(len(files), unit="출력 파일", message=f"출력 파일 {len(files)}개")
    type_counts: Counter[str] = Counter()
    seen_sources: set[str] = set()
    for record in MemoryVolatilityProvider().collect_files(files):
        ctx.check_cancel()
        payload = record.to_dict()
        details = dict(payload.get("details") or {})
        details["memory_artifact_type"] = payload.get("artifact_type")
        details["provider"] = payload.get("provider")
        details["supported"] = payload.get("supported")
        type_counts[str(payload.get("artifact_type"))] += 1
        source = str(details.get("source_path") or payload.get("path") or "")
        if source and source not in seen_sources:
            seen_sources.add(source)
            ctx.advance(message=f"{Path(source).name} 가져오는 중")
        ctx.write_row(ctx.row(details, path=str(payload.get("path") or "")))
    ctx.summary.update(
        {
            "volatility_output_dir": str(directory),
            "file_count": len(files),
            "skipped_link_count": walk_stats.skipped_links,
            **unreadable_summary(walk_stats),
            "imported_file_count": len(seen_sources),
            "artifact_type_counts": dict(type_counts),
        }
    )


# --- cross-case -------------------------------------------------------------------------


class CrossCaseOptions(_Options):
    case_ids: list[str] = Field(..., min_length=1, max_length=20)
    max_shared: int = Field(500, ge=1, le=5000)


def cross_case_eligibility(job) -> dict[str, object]:
    """Run-list fields for the cross-case dialog (no DB is opened; one ``stat``).

    ``case_db_available``: the run's canonical case DB file exists.
    ``cross_case_eligible``: the run can be picked as a ``case_ids`` entry
    (completed/failed, summary with output dir, case DB present); otherwise
    ``cross_case_ineligible_reason`` says why in Korean (else ``None``).
    """
    from ...core.jobs import confined_run_output_dir
    from ...core.run.persist import CASE_DB_FILE_NAME
    from .analyses import RUN_READY_STATUSES

    available = False
    reason: str | None = None
    if job.summary is None:
        reason = "처리 작업 요약이 없어 비교할 수 없습니다"
    else:
        try:
            output_dir = confined_run_output_dir(job)
        except PermissionError as exc:
            reason = str(exc)
        except RuntimeError:
            reason = "처리 작업 요약에 출력 디렉터리가 없어 비교할 수 없습니다"
        else:
            try:
                available = (Path(output_dir).expanduser() / CASE_DB_FILE_NAME).is_file()
            except OSError:
                available = False
            if not available:
                reason = "케이스 DB(rapidtriage-case.db)가 없어 비교할 수 없습니다"
    if job.status not in RUN_READY_STATUSES:
        reason = "완료되거나 실패한 처리 작업만 비교할 수 있습니다"
    return {
        "case_db_available": available,
        "cross_case_eligible": reason is None,
        "cross_case_ineligible_reason": reason,
    }


def _run_case_database(store, run_id: str) -> Path:
    from ...core.case_db.run_locator import canonical_run_case

    try:
        scope = run_scope(store, run_id)
    except HTTPException as exc:
        if exc.status_code == 404:
            raise HTTPException(status_code=400, detail=f"케이스(처리 작업)를 찾을 수 없습니다: {run_id}") from exc
        raise HTTPException(status_code=400, detail=f"케이스(처리 작업)가 완료되지 않았습니다: {run_id}") from exc
    database, _case_id = canonical_run_case(scope.summary, run_id)
    if not database.is_file():
        raise HTTPException(status_code=400, detail=f"케이스 DB가 없습니다: {run_id} ({database})")
    return database


class _OccurrenceLocator:
    """Case-DB occurrence (database, case scope, citation id) -> run-output row ``{collection, kind, locator}``.

    Uses the review-map resolver (``RunLocatorIndex.locate``) of the run that
    owns the database, so a cross-case row links straight to the other
    case's files/artifacts row. One read-only connection per database.
    """

    def __init__(self, store, databases: Mapping[str, str]) -> None:
        self.store = store
        self.databases = databases
        self._connections: dict[str, sqlite3.Connection] = {}
        self._indexes: dict[tuple[str, str], object] = {}

    def _index(self, database: str, case_scope: str):
        from ...core.case_db.run_locator import RunLocatorIndex

        key = (database, case_scope)
        if key in self._indexes:
            return self._indexes[key]
        index = None
        run_id = self.databases.get(database)
        try:
            scope = run_scope(self.store, run_id) if run_id else None
            if scope is not None:
                connection = self._connections.get(database)
                if connection is None:
                    connection = sqlite3.connect(f"{Path(database).as_uri()}?mode=ro", uri=True)
                    self._connections[database] = connection
                outputs = scope.summary.get("outputs")
                index = RunLocatorIndex(
                    connection, case_scope, outputs if isinstance(outputs, Mapping) else {}, output_dir=scope.output_dir
                )
        except (HTTPException, sqlite3.Error, OSError, ValueError):
            index = None
        self._indexes[key] = index
        return index

    def locate(self, database: str, case_scope: str, citation_id: str, table: str) -> dict[str, str] | None:
        index = self._index(database, case_scope)
        if index is None or not citation_id:
            return None
        try:
            row = index.connection.execute(  # type: ignore[attr-defined]
                f"SELECT id FROM {table} WHERE citation_id = ? AND case_id = ?", (citation_id, case_scope)
            ).fetchone()
            if row is None:
                return None
            return index.locate(table, str(row[0]))  # type: ignore[attr-defined]
        except sqlite3.Error:
            return None

    def close(self) -> None:
        for connection in self._connections.values():
            connection.close()
        self._connections.clear()


def prepare_cross_case(options: CrossCaseOptions, scope: RunScope) -> dict[str, object]:
    case_ids = [item.strip() for item in options.case_ids if item.strip() and item.strip() != scope.run_id]
    if not case_ids:
        raise HTTPException(status_code=400, detail="비교할 다른 케이스를 하나 이상 선택하세요")
    for run_id in [scope.run_id, *case_ids]:
        _run_case_database(scope.store, run_id)
    return {"case_ids": list(dict.fromkeys(case_ids)), "max_shared": options.max_shared}


def run_cross_case(ctx: AnalysisContext) -> None:
    from ...core.cross_case import CrossCaseError, correlate_case_databases

    options: CrossCaseOptions = ctx.options  # type: ignore[assignment]
    run_ids = [ctx.scope.run_id, *options.case_ids]
    databases = {str(_run_case_database(ctx.scope.store, run_id).resolve()): run_id for run_id in run_ids}
    pair_count = len(databases) * (len(databases) - 1) // 2
    ctx.set_total(pair_count, unit="케이스 쌍", message=f"케이스 {len(databases)}개 비교 중")
    try:
        report = correlate_case_databases([Path(path) for path in databases], max_shared=options.max_shared)
    except (CrossCaseError, OSError) as exc:
        raise AnalysisFailure(f"교차 케이스 비교 실패: {exc}") from exc
    ctx.check_cancel()

    def cases(occurrences: list[Mapping[str, object]]) -> list[str]:
        return sorted({databases.get(str(Path(str(o.get("database"))).resolve()), str(o.get("scope"))) for o in occurrences})

    locator = _OccurrenceLocator(ctx.scope.store, databases)

    def occurrence_rows(occurrences: list[Mapping[str, object]], kind: str) -> list[dict[str, object]]:
        table = "artifact" if kind == "artifact" else "file_record"
        rows: list[dict[str, object]] = []
        for o in occurrences[:20]:
            database = str(Path(str(o.get("database"))).resolve())
            run_id = databases.get(database, "")
            rows.append(
                {
                    "case_id": run_id,
                    # The run to open for this occurrence (same value as case_id, explicit for links).
                    "run_id": run_id or None,
                    "case_scope": o.get("case_id"),
                    "citation_id": o.get("citation_id"),
                    "path": o.get("path"),
                    # Row of that run's output (review-map shape) or None when the case DB row
                    # has no run-output locator (e.g. imported from elsewhere).
                    "target": locator.locate(database, str(o.get("case_id") or ""), str(o.get("citation_id") or ""), table),
                }
            )
        return rows

    groups = (
        ("shared_hashes", lambda e: (str(e.get("value")), str(e.get("algorithm")))),
        ("shared_paths", lambda e: (str(e.get("normalized_path")), "path")),
        ("shared_artifact_identifiers", lambda e: (f"{e.get('artifact_type')}: {e.get('title')}", "artifact")),
    )
    try:
        for name, describe in groups:
            for entry in report.get(name) or []:
                ctx.check_cancel()
                indicator, kind = describe(entry)
                occurrences = [o for o in entry.get("occurrences") or [] if isinstance(o, Mapping)]
                ctx.write_row(
                    ctx.row(
                        {
                            "indicator": indicator,
                            "kind": kind,
                            "cases": cases(occurrences),
                            "first_seen": None,
                            "last_seen": None,
                            "occurrence_count": entry.get("occurrence_count"),
                            "scope_count": entry.get("scope_count"),
                            "occurrences": occurrence_rows(occurrences, kind),
                        }
                    )
                )
    finally:
        locator.close()
    ctx.advance(pair_count)
    _write_json(ctx.directory / "cross-case-correlation.json", report)
    ctx.summary.update(
        {
            "case_ids": run_ids,
            **(report.get("summary") or {}),
            "report_hash": report.get("report_hash"),
            "limitation": "케이스 DB에는 지표 시각이 없어 first_seen/last_seen은 비어 있습니다.",
        }
    )


# --- search-index ---------------------------------------------------------------------------


class SearchIndexOptions(_Options):
    mode: Literal["full", "incremental"] = "full"
    analysis_ids: list[str] = Field(default_factory=list, max_length=200)

    @field_validator("analysis_ids")
    @classmethod
    def _analysis_ids(cls, value: list[str]) -> list[str]:
        for item in value:
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", item or ""):
                raise ValueError(f"분석 id 형식이 아닙니다: {item!r}")
        return value


def run_search_index(ctx: AnalysisContext) -> None:
    """Build (``full``) or update (``incremental``) ``rapidtriage-search.db`` (plan search §3.0).

    One progress unit per output file / analysis; the build checks for
    cancellation every 500 rows. No result rows: the summary carries
    ``doc_count``, ``by_domain``, ``text_bytes``, ``db_bytes``, ``elapsed_s``,
    ``skipped`` and ``tokenizer``.
    """
    from ...core.artifact_domains import artifact_type_domain
    from ...core.search_index.build import (
        BuildHooks,
        IndexSwapFailed,
        build_search_index,
    )

    options: SearchIndexOptions = ctx.options  # type: ignore[assignment]
    hooks = BuildHooks(
        set_total=lambda total: ctx.set_total(total, unit="출력 파일", message="색인할 출력 파일을 셌습니다"),
        advance=lambda message: ctx.advance(message=message),
        check_cancel=ctx.check_cancel,
    )
    try:
        summary = build_search_index(
            ctx.scope.output_dir,
            ctx.scope.summary,
            run_id=ctx.scope.run_id,
            mode=options.mode,
            analysis_ids=options.analysis_ids,
            hooks=hooks,
            domain_of=artifact_type_domain,
            load_state=ANALYSIS_RUNNER.load_state,
        )
    except IndexSwapFailed as exc:
        # The old index stays; ``summary.status = build-failed-swap`` feeds GET …/search/index.
        ctx.summary.update(exc.summary)
        raise AnalysisFailure(exc.reason) from exc
    ctx.summary.update(summary)


class ArtifactExportOptions(_Options):
    pass


def run_artifact_export_kind(ctx: AnalysisContext) -> None:
    """Build the run's artifact-export workbook + hash manifest in the background (N18).

    Previously this ran synchronously inside the POST handler, blocking the request for the
    minutes a ~1M-row workbook takes to stream; it now runs here like ``search-index``, with
    progress read from the same per-row callback ``core.artifact_export`` already calls.
    """
    from .runops import build_run_artifact_export

    ctx.set_total(None, unit="행", message="내보내기 준비 중")

    def progress(total_rows: int) -> None:
        ctx.check_cancel()
        done = ctx.progress_done()
        if total_rows > done:
            ctx.advance(total_rows - done)

    result = build_run_artifact_export(
        ctx.scope.store,
        ctx.scope.run_id,
        generated_by=ctx.state.get("requested_by") if isinstance(ctx.state.get("requested_by"), str) else None,
        progress=progress,
    )
    ctx.summary.update(result)


# --- triage-flags ---------------------------------------------------------------------------


class TriageFlagsOptions(_Options):
    # Optional incident window (ISO-8601) for the window-dependent rules.
    incident_start: str | None = Field(default=None, max_length=64)
    incident_end: str | None = Field(default=None, max_length=64)
    include_analyses: bool = True

    @field_validator("incident_start", "incident_end")
    @classmethod
    def _iso_time(cls, value: str | None) -> str | None:
        from ...core.triage_rules.base import parse_time

        if value is None or not value.strip():
            return None
        if parse_time(value.strip()) is None:
            raise ValueError(f"ISO-8601 시각 형식이 아닙니다: {value!r}")
        return value.strip()

    @model_validator(mode="after")
    def _window_order(self) -> TriageFlagsOptions:
        from ...core.triage_rules.base import parse_time

        start, end = parse_time(self.incident_start), parse_time(self.incident_end)
        if start is not None and end is not None and start > end:
            raise ValueError("사건 시작 시각이 종료 시각보다 늦습니다")
        return self


def _row_output_paths(scope: RunScope) -> tuple[dict[str, Path], Path | None]:
    """``({artifact kind: output path}, files output path)`` of the run, for the rule and derived engines."""
    outputs = scope.summary.get("outputs") if isinstance(scope.summary.get("outputs"), Mapping) else {}
    artifacts: dict[str, Path] = {}
    files_path: Path | None = None
    for name in sorted(outputs):
        try:
            path = scope.store.output_path(scope.run_id, str(name))
        except FileNotFoundError as exc:
            # WHY: an evidence output that is gone is handed on, so the engine reports it as an unread source
            # instead of a result that looks complete.
            path = Path(str(exc))
        except (KeyError, RuntimeError, OSError):
            continue
        if str(name).startswith("artifacts_"):
            artifacts[str(name).removeprefix("artifacts_")] = path
        elif name == "files":
            files_path = path
    return artifacts, files_path


def triage_inputs(scope: RunScope, *, include_analyses: bool, own_id: str | None = None):
    """Engine inputs of a run: per-kind artifacts outputs, the files output and completed analyses some rule reads."""
    from ...core.triage_rules import load_catalog
    from ...core.triage_rules.engine import TriageInputs, build_rules
    from ...core.triage_rules.stage import TRIAGE_ANALYSIS_KIND

    artifacts, files_path = _row_output_paths(scope)
    analyses: list[tuple[str, str, Path, int]] = []
    if include_analyses:
        rules = build_rules(load_catalog())
        for state in ANALYSIS_RUNNER.list_states(scope.output_dir):
            analysis_id = str(state.get("analysis_id") or "")
            kind = str(state.get("kind") or "")
            row_count = int(state.get("row_count") or 0)
            if (
                analysis_id == own_id
                or kind == TRIAGE_ANALYSIS_KIND
                or state.get("status") != "completed"
                or row_count <= 0
                or not ANALYSIS_ID_PATTERN.fullmatch(analysis_id)
            ):
                continue
            if any(rule.accepts("analysis", kind, f"{kind}-row") for rule in rules):
                analyses.append((analysis_id, kind, analyses_root(scope.output_dir) / analysis_id / ROWS_FILE_NAME, row_count))
    return TriageInputs(output_dir=scope.output_dir, artifact_payloads=artifacts, files_path=files_path, analyses=analyses)


def run_triage_flags_kind(ctx: AnalysisContext) -> None:
    """Rule engine (``core.triage_rules``) over the run's outputs into ``analyses/<id>/flags.jsonl`` + ``summary.json``.

    One progress unit per row source (artifact kind, files list, analysis);
    cancellation is checked between sources and every 2,000 rows. No result
    rows: the flags are joined onto the grid rows (``triage_flags``).
    """
    from ...core.triage_rules.engine import Progress, run_triage_flags

    options: TriageFlagsOptions = ctx.options  # type: ignore[assignment]
    inputs = triage_inputs(ctx.scope, include_analyses=options.include_analyses, own_id=str(ctx.state.get("analysis_id")))
    started: list[str] = []

    def begin(kind: str, index: int, count: int) -> None:
        if not started:
            ctx.set_total(count, message=f"행 소스 {count}개 검사 시작")
        else:
            ctx.advance(message=f"{kind} 검사 중")
        started.append(kind)

    def rows(kind: str, done: int) -> None:
        ctx.set_message(f"{kind} {done:,}행 검사")

    summary = run_triage_flags(
        inputs,
        ctx.directory,
        source_label=f"analysis:{ctx.state.get('analysis_id')}",
        incident_start=options.incident_start,
        incident_end=options.incident_end,
        progress=Progress(begin=begin, rows=rows, check_cancel=ctx.check_cancel),
    )
    if started:
        ctx.advance(message="특이사항 계산 완료")
    ctx.summary.update(
        {
            key: summary.get(key)
            for key in (
                "status",
                "coverage",
                "catalog_version",
                "rule_set",
                "flagged_rows",
                "flag_count",
                "rows_by_best_grade",
                "flags_by_grade",
                "by_rule",
                "rows_scanned",
                "skipped_sources",
                "suppressed",
                "rule_errors",
                "elapsed_s",
                "limitation",
            )
        }
    )


# --- derived (통합 보기) ----------------------------------------------------------------------


class DerivedOptions(_Options):
    include_analyses: bool = True


def derived_inputs(scope: RunScope, *, include_analyses: bool, own_id: str | None = None):
    """Engine inputs of a run: per-kind artifacts outputs, the files output and completed analyses with rows."""
    from ...core.derived.engine import SKIPPED_ANALYSIS_KINDS
    from ...core.triage_rules.engine import TriageInputs

    artifacts, files_path = _row_output_paths(scope)
    analyses: list[tuple[str, str, Path, int]] = []
    if include_analyses:
        for state in ANALYSIS_RUNNER.list_states(scope.output_dir):
            analysis_id = str(state.get("analysis_id") or "")
            kind = str(state.get("kind") or "")
            row_count = int(state.get("row_count") or 0)
            if (
                analysis_id == own_id
                or kind in SKIPPED_ANALYSIS_KINDS
                or state.get("status") != "completed"
                or row_count <= 0
                or not ANALYSIS_ID_PATTERN.fullmatch(analysis_id)
            ):
                continue
            analyses.append((analysis_id, kind, analyses_root(scope.output_dir) / analysis_id / ROWS_FILE_NAME, row_count))
    return TriageInputs(output_dir=scope.output_dir, artifact_payloads=artifacts, files_path=files_path, analyses=analyses)


def run_derived_kind(ctx: AnalysisContext) -> None:
    """Derived engine (``core.derived``) over the run's outputs into ``analyses/<id>/<table>.jsonl`` + ``summary.json``.

    One progress unit per row source; cancellation is checked between sources and every 2,000 rows.
    No result rows: the tables are read by ``GET /api/runs/{id}/derived/{table}``.
    """
    from ...core.derived.engine import run_derived
    from ...core.derived.stage import SUMMARY_STATE_KEYS
    from ...core.triage_rules.engine import Progress

    options: DerivedOptions = ctx.options  # type: ignore[assignment]
    inputs = derived_inputs(ctx.scope, include_analyses=options.include_analyses, own_id=str(ctx.state.get("analysis_id")))
    started: list[str] = []

    def begin(kind: str, _index: int, count: int) -> None:
        if not started:
            ctx.set_total(count, message=f"행 소스 {count}개 읽기 시작")
        else:
            ctx.advance(message=f"{kind} 읽는 중")
        started.append(kind)

    def rows(kind: str, done: int) -> None:
        ctx.set_message(f"{kind} {done:,}행 읽음")

    summary = run_derived(
        inputs,
        ctx.directory,
        source_label=f"analysis:{ctx.state.get('analysis_id')}",
        progress=Progress(begin=begin, rows=rows, check_cancel=ctx.check_cancel),
    )
    if started:
        ctx.advance(message="통합 보기 계산 완료")
    ctx.summary.update({key: summary.get(key) for key in SUMMARY_STATE_KEYS})


# --- shared -------------------------------------------------------------------------------


def _write_json(path: Path, payload: Mapping[str, object]) -> None:
    atomic_write_json(path, payload)


# --- row labels (review board) -------------------------------------------------------

VSC_STATUS_LABELS = {"deleted": "삭제", "modified": "수정", "added": "추가"}


def _base_name(value: object) -> str:
    text = str(value or "").rstrip("\\/")
    return re.split(r"[\\/]", text)[-1] if text else ""


def analysis_kind_label(kind: str) -> str:
    """``카빙 결과`` etc.: the kind's label + "결과" (unknown kinds: ``분석 결과``)."""
    spec = KIND_RUNNERS.get(kind)
    return f"{spec.label} 결과" if spec is not None else "분석 결과"


def analysis_row_title(kind: str, row: Mapping[str, object], record_index: int) -> str:
    """A human title for one analysis result row (review board, never a raw id)."""
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    path = str(row.get("path") or "")
    title = ""
    if kind == "carve":
        source = _base_name(details.get("source_path") or path)
        signature = str(details.get("signature_kind") or details.get("extension") or "후보")
        title = f"{signature} 후보 @ {details.get('offset_hex') or details.get('offset')} · {source}" if source else ""
    elif kind == "vsc-discover":
        title = str(details.get("label") or details.get("snapshot_root") or "")
    elif kind == "vsc-compare":
        status = VSC_STATUS_LABELS.get(str(details.get("status") or ""), str(details.get("status") or ""))
        title = f"{status} · {details.get('path') or _base_name(path)}" if status else str(details.get("path") or "")
    elif kind == "vsc-extract":
        title = str(details.get("path") or _base_name(details.get("destination")) or "")
    elif kind == "ntfs-meta":
        if details.get("source") == "timestamp-mismatch":
            name = str(details.get("path") or details.get("name") or "") or f"MFT 엔트리 #{details.get('entry_number')}"
            title = f"타임스탬프 불일치 · {name} ({details.get('reason') or ''})".replace(" ()", "")
        elif details.get("source") == "logfile-transaction":
            target = details.get("file_name") or (
                f"MFT 엔트리 #{details['target_mft_entry']}" if details.get("target_mft_entry") is not None else ""
            )
            title = f"$LogFile LSN {details.get('lsn')} · {details.get('redo_op_label') or details.get('record_type') or ''}"
            title = f"{title} · {target}" if target else title
        elif details.get("source") == "volume-information":
            title = f"NTFS 볼륨 정보 · VSN {details.get('volume_serial_display') or '-'} · {details.get('volume_label') or '레이블 없음'}"
        elif details.get("source") == "usn":
            name = str(details.get("path") or details.get("file_name") or "") or f"MFT 엔트리 #{details.get('entry_number')}"
            reason = str(details.get("reason") or "")
            title = f"USN {reason} · {name}" if reason else f"USN · {name}"
        else:
            name = str(details.get("path") or details.get("name") or "")
            state = "" if details.get("in_use", True) else " (삭제됨)"
            title = (name or f"MFT 엔트리 #{details.get('entry_number')} (이름 없음)") + state
    elif kind == "ocr-batch":
        title = _base_name(details.get("source_path") or path)
        text = " ".join(str(details.get("text") or "").split())
        if title and text:
            title = f"{title} · {text[:60]}"
    elif kind == "memory-import":
        name = _base_name(path) or str(details.get("name") or details.get("process_name") or "")
        title = f"{details.get('memory_artifact_type') or '메모리'} · {name}" if name else str(details.get("memory_artifact_type") or "")
    elif kind == "cross-case":
        title = f"{details.get('kind') or '지표'} · {details.get('indicator') or ''}".rstrip(" ·")
    elif kind == "url-carve":
        title = f"{details.get('host') or 'URL'} @ {details.get('offset_hex') or ''} · {_base_name(details.get('source_path') or path)}"
    return title.strip() or f"{analysis_kind_label(kind)} #{record_index}"



_COMMON_LABELS = {
    "ext": "확장자",
    "kinds": "시그니처 종류",
    "max_scan_bytes": "파일당 최대 스캔 바이트",
    "max_carve_bytes": "후보당 최대 카빙 바이트",
    "max_candidates": "최대 후보 수",
    "extract": "카빙 파일 저장",
    "include_rejected": "거부된 후보 행 포함",
    "max_depth": "최대 탐색 깊이",
    "snapshot_root": "스냅샷 루트",
    "hash": "해시 비교",
    "case_sensitive": "대소문자 구분",
    "max_records": "최대 기록 수",
    "status": "변경 상태",
    "max_file_count": "최대 파일 수",
    "max_total_bytes": "최대 총 바이트",
    "overwrite": "덮어쓰기",
    "output_dir": "출력 디렉터리",
    "partition_start_sector": "파티션 시작 섹터",
    "full_journal": "전체 저널",
    "timestamp_mismatch": "타임스탬프 불일치 행",
    "logfile": "$LogFile 파싱",
    "logfile_path": "$LogFile 파일",
    "boot_path": "$Boot 파일",
    "parse": "파싱",
    "image_path": "디스크 이미지",
    "target": "대상",
    "target.kind": "대상 종류",
    "target.locators": "대상 로케이터",
    "max_items": "최대 이미지 수",
    "languages": "OCR 언어",
    "retry_failures": "실패 재시도",
    "volatility_output_dir": "Volatility 출력 디렉터리",
    "case_ids": "비교 케이스",
    "max_shared": "최대 공유 지표 수",
    "mode": "색인 방식",
    "analysis_ids": "분석 id",
    "incident_start": "사건 시작 시각",
    "incident_end": "사건 종료 시각",
    "include_analyses": "분석 결과 포함",
    "sources": "소스 종류",
    "ascii_urls": "ASCII URL",
    "utf16_urls": "UTF-16LE URL",
}

KIND_RUNNERS: dict[str, AnalysisSpec] = {
    spec.kind: spec
    for spec in (
        AnalysisSpec("carve", "카빙", "파일", CarveOptions, run_carve, prepare_carve, _COMMON_LABELS),
        AnalysisSpec("vsc-discover", "볼륨 섀도우 탐색", "디렉터리", VscDiscoverOptions, run_vsc_discover, None, _COMMON_LABELS),
        AnalysisSpec(
            "vsc-compare", "볼륨 섀도우 비교", "파일 인덱스 항목", VscCompareOptions, run_vsc_compare, prepare_vsc_compare, _COMMON_LABELS
        ),
        AnalysisSpec("vsc-extract", "볼륨 섀도우 추출", "파일", VscExtractOptions, run_vsc_extract, prepare_vsc_extract, _COMMON_LABELS),
        AnalysisSpec("ntfs-meta", "NTFS 메타(MFT/USN)", "단계·레코드", NtfsMetaOptions, run_ntfs_meta, prepare_ntfs_meta, _COMMON_LABELS),
        AnalysisSpec("ocr-batch", "OCR 일괄", "이미지", OcrBatchOptions, run_ocr_batch, prepare_ocr_batch, _COMMON_LABELS),
        AnalysisSpec(
            "memory-import", "메모리(Volatility 가져오기)", "출력 파일", MemoryImportOptions, run_memory_import, prepare_memory_import, _COMMON_LABELS
        ),
        AnalysisSpec("cross-case", "교차 케이스", "케이스 쌍", CrossCaseOptions, run_cross_case, prepare_cross_case, _COMMON_LABELS),
        AnalysisSpec("search-index", "검색 색인", "출력 파일", SearchIndexOptions, run_search_index, None, _COMMON_LABELS),
        AnalysisSpec("triage-flags", "특이사항", "행 소스", TriageFlagsOptions, run_triage_flags_kind, None, _COMMON_LABELS),
        AnalysisSpec("derived", "통합 보기", "행 소스", DerivedOptions, run_derived_kind, None, _COMMON_LABELS),
        AnalysisSpec("url-carve", "URL 카빙", "파일", UrlCarveOptions, run_url_carve, prepare_url_carve, _COMMON_LABELS),
        AnalysisSpec("artifact-export", "전체 아티팩트 내보내기", "행", ArtifactExportOptions, run_artifact_export_kind, None, _COMMON_LABELS),
    )
}

ARTIFACT_EXPORT_KIND = "artifact-export"
