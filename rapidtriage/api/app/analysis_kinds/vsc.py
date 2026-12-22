"""``vsc-discover`` / ``vsc-compare`` / ``vsc-extract``: volume shadow copy snapshots."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Literal

from fastapi import HTTPException
from pydantic import Field

from ..analyses import (
    ANALYSIS_ROOTS_ENV,
    AnalysisContext,
    AnalysisFailure,
    RunScope,
    _root_forms,
    _under_any,
    analyses_root,
    atomic_write_json,
    extra_analysis_roots,
)
from ..helpers import allowed_source_roots
from .base import GIB, _Options

# --- VSC ------------------------------------------------------------------------


class VscDiscoverOptions(_Options):
    # The scan root's parent is searched at most one level deep (plan §3.2).
    max_depth: int = Field(1, ge=0, le=1)


def run_vsc_discover(ctx: AnalysisContext) -> None:
    from ....core.vsc import VscCompareError, discover_vsc_snapshot_roots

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
    atomic_write_json(ctx.directory / "vsc-discovery.json", payload)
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
    from ....core.vsc import is_run_output_dir, stable_json_hash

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
    from ....core.vsc import VscCompareError, compare_vsc_snapshots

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
    atomic_write_json(ctx.directory / "vsc-compare.json", payload)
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
    from ....core.vsc import VscCompareError, extract_vsc_changes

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
    atomic_write_json(ctx.directory / "rapidtriage-vsc-extract.json", manifest)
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
