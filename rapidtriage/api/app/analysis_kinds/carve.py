"""``carve``: signature carving over the scan root."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterator, Mapping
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
    partly_searched_row,
)
from ....core.carving.allocation import UNKNOWN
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
            items = [item.strip() for item in value.split(",") if item.strip()]
            if value.strip() and not items:
                raise ValueError("확장자 값이 비어 있습니다")
            return items or None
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
        if not wanted:
            raise ValueError(f"시그니처 종류 값이 비어 있습니다 (가능: {', '.join(SIGNATURE_KINDS)})")
        return wanted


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
    with spool.open("w", encoding="utf-8", errors="backslashreplace") as out:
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


class _CarveTally:
    """Row writer + counters of one carve."""

    def __init__(self, ctx: AnalysisContext, options: CarveOptions) -> None:
        self.ctx = ctx
        self.options = options
        self.candidates = 0
        self.rejected = 0
        self.rejected_rows = 0
        self.last_offset = 0
        self.kind_counts: Counter[str] = Counter()
        self.status_counts: Counter[str] = Counter()
        self.deletion_state_counts: Counter[str] = Counter()

    def write(self, entry: dict[str, object]) -> None:
        # Rows are written as each candidate is built, so a cancel inside a
        # large file keeps the candidates found before it.
        status = str(entry.get("status") or "")
        recovery = entry.get("recovery")
        deletion_state = recovery.get("deletion_state") if isinstance(recovery, Mapping) else None
        if status == STATUS_REJECTED:
            self.rejected += 1
            if not self.options.include_rejected or self.rejected_rows >= self.options.max_candidates:
                return
            self.rejected_rows += 1
        else:
            self.candidates += 1
            self.last_offset = int(entry.get("offset") or 0)  # type: ignore[call-overload]
            self.kind_counts[str(entry.get("kind"))] += 1
            self.deletion_state_counts[str(deletion_state or UNKNOWN)] += 1
        self.status_counts[status] += 1
        notes = status
        if entry.get("rejected_reason"):
            notes = f"{status}: {entry['rejected_reason']}"
        self.ctx.write_row(
            self.ctx.row(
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
                    "deletion_state": deletion_state or UNKNOWN,
                },
                path=str(entry.get("source_path") or ""),
            )
        )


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
    tally = _CarveTally(ctx, options)
    scanned_files = 0
    scanned_bytes = 0
    skipped: list[dict[str, object]] = []
    partly_searched: list[dict[str, object]] = []
    partly_searched_count = 0
    cap_reached = False
    scan_stats: dict[str, object] = {}

    for path in _iter_spooled(spool):
        ctx.check_cancel()
        if tally.candidates >= options.max_candidates:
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
                remaining=options.max_candidates - tally.candidates,
                signatures=signatures,
                check_cancel=ctx.check_cancel,
                on_entry=tally.write,
                count_rejected=False,
                # WHY: hunt4 evidence — with uncounted rejections a kind stops being checked in a source after
                # MAX_UNCOUNTED_REJECTIONS_PER_KIND; only these stats say so, and coverage was reported complete.
                stats=scan_stats,
            )
        except OSError as exc:
            skipped.append({"path": str(path), "reason": f"read-error:{exc}"})
            ctx.advance()
            continue
        scanned_files += 1
        scanned_bytes += scanned
        capped = tally.candidates >= options.max_candidates
        searched = tally.last_offset + 1 if capped else scanned
        if searched < size:
            partly_searched_count += 1
            if len(partly_searched) < 200:
                reason = "candidate-cap-reached" if capped else "scan-size-cap"
                partly_searched.append(partly_searched_row(path, size, searched, reason))
        ctx.advance(message=f"{path.name} · 후보 {tally.candidates}건")
    if cap_reached or tally.candidates >= options.max_candidates:
        # Remaining sources are skipped by the cap: the job is done, not 2% done.
        done = ctx.progress_done()
        ctx.set_total(done, message=f"후보 상한 {options.max_candidates}건 도달 · 파일 {done}/{source_count}개 확인")
    elif partly_searched_count:
        ctx.set_message(f"후보 {tally.candidates}건 · 일부만 봄: 파일 {partly_searched_count:,}개(결과 요약에 본 범위)")
    rejection_capped = dict(scan_stats.get("rejection_capped_kinds") or {})
    ctx.summary.update(
        {
            "source_root": str(root),
            "source_file_count": source_count,
            # Symlinks/junctions are never followed (evidence integrity); counted here.
            "skipped_link_count": walk_stats.skipped_links,
            "pruned_output_dir_count": walk_stats.pruned_dirs,
            "scanned_file_count": scanned_files,
            "scanned_byte_count": scanned_bytes,
            "candidate_count": tally.candidates,
            # Structurally rejected header matches: never counted toward the cap.
            "rejected_count": tally.rejected,
            "rejected_row_count": tally.rejected_rows,
            "candidate_cap_reached": cap_reached or tally.candidates >= options.max_candidates,
            "kind_counts": dict(tally.kind_counts),
            "status_counts": dict(tally.status_counts),
            # WHY: a picture carved out of a document is not evidence from free space, so candidates are counted by the state of their source.
            "deletion_state_counts": dict(tally.deletion_state_counts),
            "search_coverage": (
                "partial" if partly_searched_count or cap_reached or skipped or rejection_capped else "complete"
            ),
            # WHY: signature kind -> evidence sources where it stopped being checked after too many structural rejections.
            "rejection_capped_kinds": rejection_capped,
            "partly_searched_count": partly_searched_count,
            "partly_searched": partly_searched,
            "skipped_count": len(skipped),
            "skipped": skipped[:200],
            "extract_dir": str(carved_dir) if options.extract else None,
            "limitation": "시그니처 카빙은 선별 보조 수단입니다. 후보는 헥스 뷰어에서 offset을 확인한 뒤 인용하세요.",
        }
    )
