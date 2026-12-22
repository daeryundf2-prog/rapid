"""``carve``: signature carving over the scan root."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

from pydantic import Field, field_validator

from ....core.carving import (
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
from ....core.link_safe_walk import WalkStats
from ..analyses import AnalysisContext, AnalysisFailure, RunScope
from .base import GIB, _Options, iter_evidence_files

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
            out.write(json.dumps(str(path), ensure_ascii=False) + "\n")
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
            "limitation": "시그니처 카빙은 선별 보조 수단입니다. 후보는 헥스 뷰어에서 offset을 확인한 뒤 인용하세요.",
        }
    )
