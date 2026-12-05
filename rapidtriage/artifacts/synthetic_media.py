from __future__ import annotations

import importlib
import shutil
import time
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..core import collection_index
from ..core.hash_cache import compute_hashes_fresh
from ..core.models import ArtifactRecord
from ..core.source_bytes import changed_source_record, named_as_source, source_copy
from ._walk import iter_evidence_paths

PARSER_VERSION = "synthetic-media-deepfake-lens-v1"
DEEPFAKE_LENS_MODULE = "deepfake_lens"
DEEPFAKE_LENS_SCAN_JSON_SCHEMA_VERSION = 1
# deepfake_lens.core analyze_file only inspects these formats today; keep the
# local copy so the provider can report coverage even when the optional
# dependency is absent.
SYNTHETIC_MEDIA_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp"}
SYNTHETIC_MEDIA_TEXT_EXTENSIONS = {".txt", ".md"}
SYNTHETIC_MEDIA_MAX_FILES = 512
SYNTHETIC_MEDIA_MAX_FILE_BYTES = 256 * 1024 * 1024
# Bounded-read limits passed through to deepfake_lens.analyze_file.
SYNTHETIC_MEDIA_TEXT_BYTES = 64 * 1024
SYNTHETIC_MEDIA_METADATA_BYTES = 4 * 1024 * 1024
SYNTHETIC_MEDIA_SIGNAL_LIMIT = 25
# Parser-quality r2: per-collect CPU budget for deepfake_lens.analyze_file.
# Measured with time.thread_time() (CPU of the collecting thread), so waiting
# for the GIL under the threaded parser scheduler does not count and the cap
# only trips on genuinely expensive inputs. When it trips, the remaining
# candidates are counted as unscanned and the summary discloses
# scan_capped / scan_cap_reason (the 512-file cap uses the same fields).
SYNTHETIC_MEDIA_SCAN_CPU_BUDGET_SECONDS = 120.0
SYNTHETIC_MEDIA_SCAN_BUDGET_REASON = "cpu-time-budget"
SYNTHETIC_MEDIA_SCORE_SEMANTICS = "prioritization-score-not-truth-label"
SYNTHETIC_MEDIA_SCORE_GUIDANCE = (
    "deepfake-lens score orders files for examiner review only. It is not an "
    "authenticity verdict and must not be reported as proof that media is or "
    "is not synthetic. Pair with limitations and examiner validation."
)


_IMPORT_ERRORS: dict[str, str] = {}

SYNTHETIC_MEDIA_SKIP_REASON = (
    "선택 의존성 deepfake_lens 모듈을 가져오지 못해 합성 미디어 선별을 건너뛰었습니다."
)


def deepfake_lens_module():
    """Return the imported deepfake_lens module or None when unavailable.

    The real import exception text is kept (``deepfake_lens_import_error``) so
    the status record's ``import_error_detail`` says *why* the optional
    dependency is missing; ``skip_reason`` itself stays a stable sentence.
    """
    try:
        module = importlib.import_module(DEEPFAKE_LENS_MODULE)
    except Exception as exc:  # optional dependency: any import failure is a skip
        _IMPORT_ERRORS[DEEPFAKE_LENS_MODULE] = f"{type(exc).__name__}: {exc}"[:500]
        return None
    _IMPORT_ERRORS.pop(DEEPFAKE_LENS_MODULE, None)
    return module


def deepfake_lens_import_error() -> str:
    return _IMPORT_ERRORS.get(DEEPFAKE_LENS_MODULE, "")


def deepfake_lens_cli_path() -> str:
    return shutil.which("deepfake-lens") or ""


class SyntheticMediaProvider:
    collector_kind = "synthetic-media"
    name = "synthetic-media-artifacts"
    description = (
        "Optional deepfake-lens screening of image/text evidence; emits "
        "prioritization scores for review ordering, not truth labels"
    )
    target_platform = "any"

    def supported(self) -> bool:
        return deepfake_lens_module() is not None

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        module = deepfake_lens_module()
        if module is None:
            yield build_unavailable_record(root)
            return
        candidates = iter_synthetic_media_candidates(root)
        # shutil.which walks PATH x PATHEXT (~50 ms per call on Windows); it
        # was called once per scanned file (26 of 52 s on run-subset8).
        cli_path = deepfake_lens_cli_path()
        scanned = 0
        skipped_oversize = 0
        failed = 0
        capped = False
        budget_exhausted = False
        unscanned = 0
        cpu_started = time.thread_time()
        for path in candidates:
            if not budget_exhausted and time.thread_time() - cpu_started > SYNTHETIC_MEDIA_SCAN_CPU_BUDGET_SECONDS:
                budget_exhausted = True
            if budget_exhausted or scanned + skipped_oversize >= SYNTHETIC_MEDIA_MAX_FILES:
                # Keep counting so the cap is disclosed with the real remainder.
                capped = True
                unscanned += 1
                continue
            resolved = path.resolve()
            try:
                size = resolved.stat().st_size
            except OSError:
                size = 0
            if size > SYNTHETIC_MEDIA_MAX_FILE_BYTES:
                skipped_oversize += 1
                continue
            scanned += 1
            record = scan_file_record(module, resolved, cli_path=cli_path)
            if record.details.get("scan_status") == "error":
                failed += 1
            yield record
        yield build_scan_summary_record(
            root,
            scanned=scanned,
            skipped_oversize=skipped_oversize,
            failed=failed,
            capped=capped,
            unscanned=unscanned,
            budget_exhausted=budget_exhausted,
        )


def iter_synthetic_media_candidates(root: Path) -> Iterable[Path]:
    suffixes = SYNTHETIC_MEDIA_IMAGE_EXTENSIONS | SYNTHETIC_MEDIA_TEXT_EXTENSIONS
    # Suffix first (string check), then is_file(): same paths in the same
    # order, without a stat() for every non-media evidence path.
    matching = (path for path in iter_evidence_paths(root, "*") if path.suffix.lower() in suffixes)
    for path in sorted(matching, key=lambda item: str(item).lower()):
        if path.is_file():
            yield path


def scan_file_record(module: object, path: Path, *, cli_path: str | None = None) -> ArtifactRecord:
    resolved = path.resolve()
    # WHY: deepfake_lens takes a file name. It scans a private copy made from one read of the evidence,
    # so the scan, the size and the hashes describe the same bytes even if the file is replaced.
    try:
        with source_copy(resolved) as (staged, _digest):
            return scan_staged_copy(module, resolved, staged, cli_path=cli_path)
    except collection_index.ChangedDuringCollectionError:
        return changed_source_record(SyntheticMediaProvider.name, resolved)
    except OSError as exc:
        return build_error_record(resolved, error=f"{type(exc).__name__}: {exc}")


def scan_staged_copy(module: object, resolved: Path, staged: Path, *, cli_path: str | None) -> ArtifactRecord:
    source_hashes = compute_hashes_fresh(staged)
    try:
        item = module.analyze_file(
            staged,
            text_bytes=SYNTHETIC_MEDIA_TEXT_BYTES,
            metadata_bytes=SYNTHETIC_MEDIA_METADATA_BYTES,
            pixel_mode="off",
        )
    except Exception as exc:
        return build_error_record(resolved, error=str(named_as_source(f"{type(exc).__name__}: {exc}", staged, resolved)))
    payload = named_as_source(scan_item_payload(item), staged, resolved)
    return build_scan_record(
        resolved, stat_size=staged.stat().st_size, source_hashes=source_hashes, payload=payload, cli_path=cli_path
    )


def scan_item_payload(item: object) -> dict[str, object]:
    to_json = getattr(item, "to_json", None)
    if callable(to_json):
        payload = to_json()
        if isinstance(payload, Mapping):
            return dict(payload)
    if isinstance(item, Mapping):
        return dict(item)
    return {"status": "error", "error": "unrecognized deepfake_lens analyze_file result"}


def build_scan_record(
    path: Path,
    *,
    stat_size: int,
    source_hashes: Mapping[str, str],
    payload: Mapping[str, object],
    cli_path: str | None = None,
) -> ArtifactRecord:
    result = payload.get("result")
    result_payload = result if isinstance(result, Mapping) else {}
    signals = result_payload.get("signals")
    signal_rows = [dict(row) for row in signals if isinstance(row, Mapping)][:SYNTHETIC_MEDIA_SIGNAL_LIMIT] if isinstance(signals, list) else []
    limitations = result_payload.get("limitations")
    model_analysis = result_payload.get("model_analysis")
    model_payload = model_analysis if isinstance(model_analysis, Mapping) else {}
    status = str(payload.get("status") or "unknown")
    details: dict[str, object] = {
        "parser": "synthetic-media-deepfake-lens",
        "parser_version": PARSER_VERSION,
        "coverage_status": "deepfake-lens-scan",
        "reportability": "triage",
        "source_path": str(path),
        "source_format": path.suffix.lower().lstrip("."),
        "source_size": stat_size,
        "source_hashes": dict(source_hashes),
        "scan_status": status,
        "scan_kind": str(payload.get("kind") or ""),
        "scan_error": str(payload.get("error") or ""),
        "deepfake_lens_schema_version": DEEPFAKE_LENS_SCAN_JSON_SCHEMA_VERSION,
        "deepfake_lens_cli_path": deepfake_lens_cli_path() if cli_path is None else cli_path,
        "score": result_payload.get("score"),
        "band": str(result_payload.get("band") or ""),
        "band_label": str(result_payload.get("band_label") or ""),
        "verdict": str(result_payload.get("verdict") or ""),
        "signals": signal_rows,
        "signal_count": len(signal_rows),
        "limitations": [str(item) for item in limitations] if isinstance(limitations, list) else [],
        "source_guess": dict(result_payload.get("source_guess") or {}) if isinstance(result_payload.get("source_guess"), Mapping) else {},
        "next_checks": [str(item) for item in result_payload.get("next_checks") or []] if isinstance(result_payload.get("next_checks"), list) else [],
        "model_analysis_available": bool(model_payload.get("available")),
        "score_semantics": SYNTHETIC_MEDIA_SCORE_SEMANTICS,
        "score_guidance": SYNTHETIC_MEDIA_SCORE_GUIDANCE,
        "parser_confidence": 0.4,
        "parser_confidence_basis": "optional heuristic screening score; not an authenticity determination",
        "evidence_strength": "triage",
        "validation_required": True,
        "validation_guidance": (
            "Treat score/band as review ordering only. Confirm with examiner review, "
            "trusted-tool comparison, or a validated forensic workflow before reporting."
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "deepfake-lens-heuristic-score-not-validated-forensic-classifier",
            "external-model-sidecar-must-be-pinned-and-provenanced",
            "known-answer-synthetic-media-corpus-required",
        ],
        "raw_result": dict(result_payload),
    }
    return ArtifactRecord(
        provider=SyntheticMediaProvider.name,
        artifact_type=f"synthetic-media-{payload.get('kind') or 'item'}",
        path=str(path),
        supported=True,
        details=details,
    )


def build_error_record(path: Path, *, error: str) -> ArtifactRecord:
    return ArtifactRecord(
        provider=SyntheticMediaProvider.name,
        artifact_type="synthetic-media-scan-error",
        path=str(path),
        supported=True,
        details={
            "parser": "synthetic-media-deepfake-lens",
            "parser_version": PARSER_VERSION,
            "coverage_status": "deepfake-lens-scan-error",
            "reportability": "triage",
            "source_path": str(path),
            "source_format": path.suffix.lower().lstrip("."),
            "scan_status": "error",
            "scan_error": error,
            "score_semantics": SYNTHETIC_MEDIA_SCORE_SEMANTICS,
            "validation_required": True,
        },
    )


def build_unavailable_record(root: Path) -> ArtifactRecord:
    import_error = deepfake_lens_import_error() or "ImportError: deepfake_lens (원인 미상)"
    try:
        candidate_count = sum(1 for _ in iter_synthetic_media_candidates(root))
    except OSError:
        candidate_count = -1
    # skip_reason/reason stay one stable sentence (they are aggregated into
    # per-provider skip_reasons counts); the environment-specific exception
    # text lives only in import_error_detail.
    reason = SYNTHETIC_MEDIA_SKIP_REASON
    return ArtifactRecord(
        provider=SyntheticMediaProvider.name,
        artifact_type="synthetic-media-scan-status",
        path=str(root.resolve()),
        supported=False,
        details={
            "parser": "synthetic-media-deepfake-lens",
            "parser_version": PARSER_VERSION,
            "coverage_status": "provider-unavailable",
            "reportability": "inventory-only",
            # Not a completed scan: the step is skipped and says why.
            "status": "skipped",
            "collection_status": "skipped",
            "scan_status": "skipped-optional-dependency",
            "skip_reason": reason,
            "reason": reason,
            "import_error_detail": import_error,
            "unscanned_candidate_count": candidate_count,
            "deepfake_lens_cli_path": deepfake_lens_cli_path(),
            "install_hint": (
                "합성 미디어 선별을 쓰려면 deepfake-lens 도구를 설치하세요 "
                "(pip install deepfake-lens 또는 PYTHONPATH에 체크아웃 추가)."
            ),
            "score_semantics": SYNTHETIC_MEDIA_SCORE_SEMANTICS,
            "validation_required": False,
        },
    )


def build_scan_summary_record(
    root: Path,
    *,
    scanned: int,
    skipped_oversize: int,
    failed: int,
    capped: bool,
    unscanned: int = 0,
    budget_exhausted: bool = False,
) -> ArtifactRecord:
    if capped:
        scan_status = "partial"
    elif failed:
        scan_status = "completed_with_errors"
    else:
        scan_status = "completed"
    return ArtifactRecord(
        provider=SyntheticMediaProvider.name,
        artifact_type="synthetic-media-scan-summary",
        path=str(root.resolve()),
        supported=True,
        details={
            "parser": "synthetic-media-deepfake-lens",
            "parser_version": PARSER_VERSION,
            "coverage_status": "deepfake-lens-scan-summary",
            "reportability": "triage",
            "scan_status": scan_status,
            "scan_file_count": scanned,
            "scan_error_count": failed,
            "skipped_oversize_count": skipped_oversize,
            "scan_capped": capped,
            "unscanned_candidate_count": unscanned,
            "scan_cap_note": synthetic_media_scan_cap_note(capped, unscanned, budget_exhausted),
            "max_files": SYNTHETIC_MEDIA_MAX_FILES,
            "max_file_bytes": SYNTHETIC_MEDIA_MAX_FILE_BYTES,
            "text_bytes": SYNTHETIC_MEDIA_TEXT_BYTES,
            "metadata_bytes": SYNTHETIC_MEDIA_METADATA_BYTES,
            "deepfake_lens_schema_version": DEEPFAKE_LENS_SCAN_JSON_SCHEMA_VERSION,
            "score_semantics": SYNTHETIC_MEDIA_SCORE_SEMANTICS,
            "score_guidance": SYNTHETIC_MEDIA_SCORE_GUIDANCE,
            "validation_required": True,
            # Only present when the CPU budget tripped, so uncapped output is
            # unchanged.
            **(
                {
                    "scan_cap_reason": SYNTHETIC_MEDIA_SCAN_BUDGET_REASON,
                    "scan_cpu_budget_seconds": SYNTHETIC_MEDIA_SCAN_CPU_BUDGET_SECONDS,
                }
                if budget_exhausted
                else {}
            ),
        },
    )


def synthetic_media_scan_cap_note(capped: bool, unscanned: int, budget_exhausted: bool) -> str:
    if budget_exhausted:
        return (
            f"선별 CPU 시간 예산 {SYNTHETIC_MEDIA_SCAN_CPU_BUDGET_SECONDS:g}초를 넘어 "
            f"{unscanned}개 파일은 선별하지 않았습니다."
        )
    if capped:
        return f"상한 {SYNTHETIC_MEDIA_MAX_FILES}개 초과로 {unscanned}개 파일은 선별하지 않았습니다."
    return ""
