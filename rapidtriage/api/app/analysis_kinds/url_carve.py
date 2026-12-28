"""``url-carve``: URL strings in page files, dumps and image free clusters."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from fastapi import HTTPException
from pydantic import Field, model_validator

from ....core.link_safe_walk import WalkStats
from ..analyses import AnalysisContext, AnalysisFailure, RunScope
from .base import GIB, _Options, iter_evidence_files
from .ntfs_inputs import raw_mft_record_size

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
        from ....core.url_carving import SOURCE_LABELS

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
    from ....core.derived.url_classes import load_url_classes
    from ....core.url_carving import (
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
    from ....core.ntfs_unalloc import (
        NtfsUnallocError,
        ScanStats,
        open_unallocated_image,
    )
    from ....core.url_carving import scan_url_windows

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
            damaged_sectors = source.damaged_sector_count
            if damaged_sectors:
                summary["image_unallocated_status"] = "partial"
                summary["image_damaged_sector_count"] = damaged_sectors
                summary["image_unallocated_error"] = (
                    f"E01 컨테이너의 섹터 {damaged_sectors:,}개가 손상되어(체크섬 불일치) 0으로 읽혔습니다. 그 자리의 URL은 찾지 못했습니다"
                )
            if source.parts_problem:
                summary["image_unallocated_status"] = "partial"
                summary["image_parts_problem"] = summary["image_unallocated_error"] = source.parts_problem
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
