"""Run input fingerprinting and incremental reuse decisions."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
from collections.abc import (
    Callable,
    Mapping,
    Sequence,
)
from pathlib import Path

from .. import collection_index
from ..forensic_accuracy import build_accuracy_gate
from ..hash_cache import HASH_ALGORITHMS
from ..incremental import fingerprint_file_index
from ..link_safe_walk import info_is_link
from .constants import (
    DEFAULT_INCREMENTAL_HASH_MAX_BYTES,
    DEFAULT_REUSABLE_JSON_MAX_BYTES,
    INCREMENTAL_INDEXING_GAP_ID,
    INCREMENTAL_INDEXING_REPORT_GRADE_BLOCKERS,
    INCREMENTAL_INDEXING_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    INCREMENTAL_TRUSTED_DIFF_BLOCKER_68,
    REUSABLE_JSON_MAX_BYTES_ENV,
)
from .fingerprint_listing import fingerprint_metadata
from .performance import performance_commercial_uplift_evidence

__all__ = [
    "STAGE_REUSE_PROFILE_VERSION",
    "build_incremental_indexing_manifest",
    "build_incremental_indexing_trusted_diff",
    "build_incremental_indexing_validation_plan",
    "build_incremental_reuse_decision_manifest",
    "build_incremental_reuse_plan",
    "build_run_evidence_identity",
    "build_run_input_fingerprint",
    "build_stage_reuse_binding",
    "compare_replay_input_fingerprint",
    "fingerprint_reuse_blockers",
    "hash_incremental_file_content",
    "incremental_file_record_index",
    "incremental_file_records_head_hash",
    "incremental_fingerprint_content_hashed",
    "incremental_fingerprint_diff_value",
    "incremental_fingerprints_equivalent",
    "incremental_indexing_assessment",
    "incremental_indexing_core_accuracy_gates",
    "load_or_build_json",
    "load_reusable_json",
    "refresh_incremental_fingerprint_manifest",
    "reusable_json_max_bytes",
    "stage_reuse_binding_matches",
]

RUN_EVIDENCE_IDENTITY_PROFILE_VERSION = "run-evidence-identity-v1"
# WHY: raise this when collectors change what they emit; a resumed run otherwise keeps evidence rows of the older parsers.
STAGE_REUSE_PROFILE_VERSION = "stage-reuse-binding-v2"


def reusable_json_max_bytes() -> int:
    """Return the resume-side JSON reload cap in bytes.

    A cached stage output larger than this limit is treated as
    non-reusable: loading it with ``json.loads`` would risk a MemoryError
    on multi-gigabyte run outputs, so the stage is rebuilt instead. The
    limit can be overridden with ``RAPIDTRIAGE_REUSABLE_JSON_MAX_BYTES``
    (``0`` disables the guard).
    """
    raw = os.environ.get(REUSABLE_JSON_MAX_BYTES_ENV)
    if raw is None:
        return DEFAULT_REUSABLE_JSON_MAX_BYTES
    try:
        return max(0, int(raw))
    except ValueError:
        return DEFAULT_REUSABLE_JSON_MAX_BYTES


def load_or_build_json(
    path: Path,
    *,
    resume: bool,
    producer,
    expected_command: str | None = None,
    required_keys: Sequence[str] = (),
    max_load_bytes: int | None = None,
    reuse_binding: Mapping[str, str] | None = None,
    still_valid: Callable[[dict[str, object]], bool] | None = None,
) -> tuple[dict[str, object], bool]:
    """Reuse ``path`` on ``resume`` when it is valid, else build it with ``producer``.

    With ``reuse_binding`` (``build_stage_reuse_binding``) a stored payload is
    reused only when it carries the same binding (same evidence, same
    content-hashed input fingerprint, same output-affecting options), and a
    freshly built payload is stamped with it (``stage_reuse``). ``still_valid`` checks what the
    payload describes on disk (extracted files); a failed check rebuilds the stage.
    """
    if resume:
        payload = load_reusable_json(
            path,
            expected_command=expected_command,
            required_keys=required_keys,
            max_load_bytes=max_load_bytes,
            reuse_binding=reuse_binding,
        )
        if payload is not None and (still_valid is None or still_valid(payload)):
            return payload, True
    payload = producer()
    if reuse_binding is not None:
        payload["stage_reuse"] = dict(reuse_binding)
    return payload, False


def load_reusable_json(
    path: Path,
    *,
    expected_command: str | None,
    required_keys: Sequence[str],
    max_load_bytes: int | None = None,
    reuse_binding: Mapping[str, str] | None = None,
    same_input: bool = True,
) -> dict[str, object] | None:
    """Valid stage payload at ``path`` or ``None``.

    ``reuse_binding`` must match the payload's ``stage_reuse`` stamp; with
    ``same_input=False`` (evidence-delta merges) the input fingerprint may
    differ but the evidence identity and options must still match.
    """
    if not path.is_file():
        return None
    limit = reusable_json_max_bytes() if max_load_bytes is None else max_load_bytes
    try:
        if limit and path.stat().st_size > limit:
            return None
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    if expected_command is not None and payload.get("command") != expected_command:
        return None
    if any(key not in payload for key in required_keys):
        return None
    if stage_payload_incomplete(payload):
        return None
    if reuse_binding is not None and not stage_reuse_binding_matches(payload, reuse_binding, same_input=same_input):
        return None
    return payload


def stage_payload_incomplete(payload: Mapping[str, object]) -> bool:
    """``True`` for a run-plan placeholder or a payload built from partial inputs.

    A stage the plan skipped/cancelled leaves a zero-row payload with
    ``plan_status``; a stage built after a cancelled/skipped provider carries
    ``inputs_partial``. Neither may be reused by ``--resume``.
    """
    summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
    for holder in (payload, summary):
        status = holder.get("plan_status")
        if status not in (None, "", "completed"):
            return True
        if holder.get("inputs_partial"):
            return True
    # WHY: Older files checkpoints could leave digests in the media cache but
    # omit them from candidate rows, so those checkpoints cannot be resumed.
    if payload.get("command") == "files" and isinstance(payload.get("candidates"), list):
        for row in payload["candidates"]:
            if isinstance(row, Mapping) and row.get("hash_scope") == "file-content":
                hashes = row.get("hashes")
                if not isinstance(hashes, Mapping) or not all(hashes.get(name) for name in HASH_ALGORITHMS):
                    return True
    return False


def _canonical_digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    ).hexdigest()


def build_run_evidence_identity(source_path: str, *, input_kind: str, scan_root: Path) -> dict[str, object]:
    """Which evidence a run read: the analyst's input path, its kind and the scanned root.

    An image/archive input also records the container file's size and
    mtime (its extracted tree lives under the output directory, so the scan
    root alone would not tell two images apart).
    """
    source = Path(source_path).expanduser()
    try:
        resolved = source.resolve()
    except OSError:
        resolved = source.absolute()
    identity: dict[str, object] = {
        "profile_version": RUN_EVIDENCE_IDENTITY_PROFILE_VERSION,
        "source_path": str(resolved),
        "input_kind": input_kind,
        "scan_root": str(scan_root),
    }
    try:
        if resolved.is_file():
            stat = resolved.stat()
            identity["source_size_bytes"] = stat.st_size
            identity["source_mtime_ns"] = int(stat.st_mtime_ns)
    except OSError:
        identity["source_stat_error"] = True
    return identity


def build_stage_reuse_binding(
    *,
    evidence_identity: Mapping[str, object],
    input_fingerprint: str,
    options: Mapping[str, object],
) -> dict[str, str]:
    """Cache key a stage payload is stamped with and must match to be reused."""
    return {
        "profile_version": STAGE_REUSE_PROFILE_VERSION,
        "evidence_identity": _canonical_digest(dict(evidence_identity)),
        "input_fingerprint": input_fingerprint,
        "options": _canonical_digest(dict(options)),
    }


def stage_reuse_binding_matches(
    payload: Mapping[str, object],
    binding: Mapping[str, str],
    *,
    same_input: bool = True,
) -> bool:
    stored = payload.get("stage_reuse")
    if not isinstance(stored, Mapping):
        return False
    keys = ["profile_version", "evidence_identity", "options"]
    if same_input:
        keys.append("input_fingerprint")
    return all(str(stored.get(key) or "") == str(binding.get(key) or "") and binding.get(key) for key in keys)


def build_run_input_fingerprint(
    root: Path,
    *,
    evidence_identity: Mapping[str, object] | None = None,
    max_files: int = collection_index.FINGERPRINT_FILE_LIMIT,
    max_content_hash_bytes: int = DEFAULT_INCREMENTAL_HASH_MAX_BYTES,
    live_listing: bool = False,
) -> dict[str, object]:
    """Build the bounded input fingerprint used for ``--resume`` decisions.

    Every file record carries ``relative_path``/``size_bytes``/``mtime_ns``
    plus a ``sha256``/``hash_status`` pair; each file up to
    ``max_content_hash_bytes`` is SHA-256 hashed into the ``fingerprint``
    digest together with ``evidence_identity``. A later ``--resume`` reuses
    outputs only when this fingerprint proves the same evidence bytes
    (``fingerprint_reuse_blockers``): files above the hash cap, unreadable
    files and a truncated scan leave the source identity unproven.
    """
    effective_max_content_hash_bytes = 0 if live_listing else max_content_hash_bytes
    hasher = hashlib.sha256()
    identity = dict(evidence_identity or {})
    if identity:
        hasher.update(_canonical_digest(identity).encode("ascii"))
    scanned_files = 0
    total_size = 0
    latest_mtime = 0.0
    truncated = False
    file_records: list[dict[str, object]] = []
    content_hashed_count = 0
    content_skipped_count = 0
    content_error_count = 0
    iterator, listing = fingerprint_metadata(root, live_listing, max_files)
    try:
        # WHY: The evidence walk uses directory entries to identify files;
        # iter_evidence_paths plus is_file() adds a stat per path that can cost
        # minutes on mounted volumes before collection starts.
        root_is_dir = root.is_dir()
        real_root = os.path.realpath(root) if root_is_dir else ""
        for entry in iterator:
            if max_files and scanned_files >= max_files:
                # Truncated only when a file exists beyond the limit: exactly
                # max_files files is a complete scan.
                truncated = True
                break
            link_target = ""
            if isinstance(entry, Path):
                path = entry
                try:
                    if root_is_dir:
                        # One lstat for a regular file (as one stat before); an in-root file link
                        # WHY: (kept by both listings) also records its target as evidence metadata, so adding,
                        # removing or retargeting an alias changes the fingerprint.
                        stat = path.lstat()
                        if info_is_link(stat):
                            stat = path.stat()
                            link_target = os.path.relpath(os.path.realpath(path), real_root).replace("\\", "/")
                    else:
                        stat = path.stat()
                except OSError:
                    continue
                size_bytes, mtime_ns, mtime = stat.st_size, int(stat.st_mtime_ns), stat.st_mtime
            else:
                path, size_bytes, mtime_ns, mtime = entry
            relative = path.relative_to(root).as_posix() if root_is_dir else path.name
            normalized_relative = relative.replace("\\", "/")
            content_sha256, hash_status = hash_incremental_file_content(
                path,
                size_bytes=size_bytes,
                max_content_hash_bytes=effective_max_content_hash_bytes,
            )
            reason = collection_index.collection_error_for(path)
            if reason:
                content_sha256, hash_status = None, "error"
            if hash_status == "hashed":
                content_hashed_count += 1
            elif hash_status == "error":
                content_error_count += 1
            else:
                content_skipped_count += 1
            hasher.update(normalized_relative.lower().encode("utf-8", errors="replace"))
            hasher.update(str(size_bytes).encode("ascii"))
            hasher.update(str(mtime_ns).encode("ascii"))
            if content_sha256:
                hasher.update(content_sha256.encode("ascii"))
            record: dict[str, object] = {
                "relative_path": normalized_relative,
                "relative_path_exact": relative,
                "size_bytes": size_bytes,
                "mtime_ns": mtime_ns,
                "sha256": content_sha256,
                "hash_status": hash_status,
            }
            if link_target:
                hasher.update(b"\0link\0" + link_target.lower().encode("utf-8", errors="replace"))
                record["link_target"] = link_target
            if reason:
                record["collection_error"] = reason
            file_records.append(record)
            scanned_files += 1
            total_size += size_bytes
            latest_mtime = max(latest_mtime, mtime)
    except OSError:
        truncated = True
    fingerprint_value = hasher.hexdigest()
    payload: dict[str, object] = {
        "command": "run-fingerprint",
        "listing": listing,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "root": str(root),
        "fingerprint": fingerprint_value,
        "summary": {
            "scanned_file_count": scanned_files,
            "total_size_bytes": total_size,
            "latest_mtime_epoch": latest_mtime,
            "max_files": max_files,
            "truncated": truncated,
            "content_hash_max_bytes": effective_max_content_hash_bytes,
            "content_hashed_file_count": content_hashed_count,
            "content_hash_skipped_file_count": content_skipped_count,
            "content_hash_error_count": content_error_count,
            "commercial_gap_ids": [INCREMENTAL_INDEXING_GAP_ID],
            "commercial_grade_ready": False,
        },
        "content_hash_policy": {
            "profile_version": "incremental-content-hash-policy-v1",
            "hash_contents": not live_listing,
            "max_content_hash_bytes": effective_max_content_hash_bytes,
            "hash_algorithm": "sha256",
            "hashed_files": content_hashed_count,
            "skipped_files": content_skipped_count,
            "error_files": content_error_count,
            "large_file_behavior": "metadata-fingerprint-only-when-size-exceeds-policy-limit",
            "commercial_claim_allowed": False,
        },
        "files": file_records,
        "evidence_identity": identity,
        "incremental_indexing_assessment": incremental_indexing_assessment(
            scanned_files=scanned_files,
            max_files=max_files,
            truncated=truncated,
            content_hashed_files=content_hashed_count,
            content_skipped_files=content_skipped_count,
        ),
        "core_accuracy_gates": incremental_indexing_core_accuracy_gates(
            scanned_files=scanned_files,
            max_files=max_files,
            truncated=truncated,
            fingerprint=fingerprint_value,
            reuse_disabled=False,
            content_hashed_files=content_hashed_count,
        ),
        "commercial_uplift_evidence": performance_commercial_uplift_evidence(
            item_number=68,
            validation_ids=[
                "input fingerprint emitted",
                "path/size/mtime metadata captured",
                "bounded per-file content hashes captured",
                "truncation disclosure",
                "per-file reindex limitation warning",
            ],
            large_data_controls=[
                "bounded fingerprint prevents unsafe reuse when source metadata changes",
                "per-file SHA-256 records support changed-file reuse planning for files inside the hash policy",
                "resume disables reuse when the input fingerprint changes",
                "scan count, total bytes, latest mtime, and truncation status are persisted",
                "the evidence explicitly warns that this is not full large-file content-hash delta indexing",
            ],
            external_validation=[
                "full large-file content-hash per-file incremental reindexing",
                "large-case validation on changed multi-million-file evidence roots",
                INCREMENTAL_TRUSTED_DIFF_BLOCKER_68,
            ],
        ),
    }
    refresh_incremental_fingerprint_manifest(payload, reuse_disabled=False)
    return payload


def refresh_incremental_fingerprint_manifest(payload: dict[str, object], *, reuse_disabled: bool) -> None:
    summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
    manifest = build_incremental_indexing_manifest(payload)
    decision_manifest = build_incremental_reuse_decision_manifest(payload, reuse_disabled=reuse_disabled)
    validation_plan = build_incremental_indexing_validation_plan(
        payload,
        manifest=manifest,
        decision_manifest=decision_manifest,
        reuse_disabled=reuse_disabled,
    )
    payload["incremental_indexing_manifest"] = manifest
    payload["incremental_reuse_decision_manifest"] = decision_manifest
    payload["incremental_indexing_report_grade_validation_plan"] = validation_plan
    payload["incremental_indexing_report_grade_validation_plan_hash"] = str(
        validation_plan.get("validation_plan_hash") or ""
    )
    payload["report_grade_ready_slot_count"] = int(validation_plan.get("ready_slot_count") or 0)
    payload["report_grade_blocking_slot_count"] = int(validation_plan.get("blocking_slot_count") or 0)
    payload["incremental_indexing_assessment"] = incremental_indexing_assessment(
        scanned_files=int(summary.get("scanned_file_count") or 0),
        max_files=int(summary.get("max_files") or 0),
        truncated=bool(summary.get("truncated")),
        content_hashed_files=int(summary.get("content_hashed_file_count") or 0),
        content_skipped_files=int(summary.get("content_hash_skipped_file_count") or 0),
        manifest_hash=str(manifest.get("manifest_hash") or ""),
        decision_manifest_hash=str(decision_manifest.get("manifest_hash") or ""),
        validation_plan=validation_plan,
    )
    payload["core_accuracy_gates"] = incremental_indexing_core_accuracy_gates(
        scanned_files=int(summary.get("scanned_file_count") or 0),
        max_files=int(summary.get("max_files") or 0),
        truncated=bool(summary.get("truncated")),
        fingerprint=str(payload.get("fingerprint") or ""),
        reuse_disabled=reuse_disabled,
        content_hashed_files=int(summary.get("content_hashed_file_count") or 0),
        manifest_hash=str(manifest.get("manifest_hash") or ""),
        decision_manifest_hash=str(decision_manifest.get("manifest_hash") or ""),
        validation_plan=validation_plan,
    )


def build_incremental_indexing_manifest(fingerprint_payload: Mapping[str, object]) -> dict[str, object]:
    summary = fingerprint_payload.get("summary") if isinstance(fingerprint_payload.get("summary"), Mapping) else {}
    policy = fingerprint_payload.get("content_hash_policy") if isinstance(fingerprint_payload.get("content_hash_policy"), Mapping) else {}
    files = fingerprint_payload.get("files") if isinstance(fingerprint_payload.get("files"), list) else []
    reuse_plan = (
        fingerprint_payload.get("incremental_reuse_plan")
        if isinstance(fingerprint_payload.get("incremental_reuse_plan"), Mapping)
        else {}
    )
    manifest_core = {
        "profile_version": "incremental-indexing-manifest-v1",
        "item_number": 30,
        "gap_id": "#30",
        "commercial_gap_ids": [INCREMENTAL_INDEXING_GAP_ID],
        "fingerprint": str(fingerprint_payload.get("fingerprint") or ""),
        "root_sha256": hashlib.sha256(
            str(fingerprint_payload.get("root") or "").encode("utf-8", errors="replace")
        ).hexdigest(),
        "scanned_file_count": int(summary.get("scanned_file_count") or 0),
        "total_size_bytes": int(summary.get("total_size_bytes") or 0),
        "max_files": int(summary.get("max_files") or 0),
        "truncated": bool(summary.get("truncated")),
        "content_hash_max_bytes": int(summary.get("content_hash_max_bytes") or 0),
        "content_hashed_file_count": int(summary.get("content_hashed_file_count") or 0),
        "content_hash_skipped_file_count": int(summary.get("content_hash_skipped_file_count") or 0),
        "content_hash_error_count": int(summary.get("content_hash_error_count") or 0),
        "file_record_count": len(files),
        "file_record_head_hash": incremental_file_records_head_hash(files),
        "content_hash_policy_hash": hashlib.sha256(
            json.dumps(dict(policy), sort_keys=True).encode("utf-8")
        ).hexdigest(),
        "reuse_plan_hash": hashlib.sha256(
            json.dumps(dict(reuse_plan), sort_keys=True).encode("utf-8")
        ).hexdigest()
        if reuse_plan
        else "",
        "resume_requested": bool(reuse_plan.get("resume_requested")) if reuse_plan else False,
        "resume_effective": bool(reuse_plan.get("resume_effective")) if reuse_plan else False,
        "resume_disabled_reason": str(reuse_plan.get("resume_disabled_reason") or "") if reuse_plan else "",
        "reindex_recommendation": str(reuse_plan.get("reindex_recommendation") or "fresh-run-no-prior-fingerprint"),
        "decision_model": "safe-full-stage-reuse-only-when-input-fingerprint-and-stage-checkpoints-match",
        "row_level_delta_reindexing": False,
        "required_external_evidence": [
            "multi-million-file changed-source replay validation",
            "large-file full content-hash delta indexing validation",
            "trusted incremental reuse manifest diff",
        ],
        "commercial_claim_allowed": False,
    }
    return {
        **manifest_core,
        "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest(),
    }


def build_incremental_reuse_decision_manifest(
    fingerprint_payload: Mapping[str, object],
    *,
    reuse_disabled: bool,
) -> dict[str, object]:
    reuse_plan = (
        fingerprint_payload.get("incremental_reuse_plan")
        if isinstance(fingerprint_payload.get("incremental_reuse_plan"), Mapping)
        else {}
    )
    rows: list[dict[str, object]] = []
    if reuse_plan:
        for change_type, decision, paths in (
            ("added", "rebuild-affected-stages", reuse_plan.get("added")),
            ("removed", "rebuild-affected-stages", reuse_plan.get("removed")),
            ("changed", "rebuild-affected-stages", reuse_plan.get("changed")),
            ("metadata-only", "verify-or-rebuild-affected-stages", reuse_plan.get("metadata_only")),
            ("unchanged-sample", "reuse-eligible-at-stage-level", reuse_plan.get("unchanged_sample")),
        ):
            if not isinstance(paths, list):
                continue
            for path in paths[:500]:
                row_core = {
                    "relative_path": str(path),
                    "change_type": change_type,
                    "reuse_decision": decision,
                    "row_level_delta_reindexing": False,
                }
                rows.append(
                    {
                        **row_core,
                        "row_hash": hashlib.sha256(
                            json.dumps(row_core, sort_keys=True).encode("utf-8")
                        ).hexdigest(),
                    }
                )
    else:
        row_core = {
            "relative_path": "",
            "change_type": "fresh-run",
            "reuse_decision": "no-prior-fingerprint",
            "row_level_delta_reindexing": False,
        }
        rows.append(
            {
                **row_core,
                "row_hash": hashlib.sha256(json.dumps(row_core, sort_keys=True).encode("utf-8")).hexdigest(),
            }
        )
    row_hashes = [str(row["row_hash"]) for row in rows]
    row_head_hash = hashlib.sha256("\n".join(row_hashes).encode("ascii")).hexdigest()
    manifest_core = {
        "profile_version": "incremental-reuse-decision-manifest-v1",
        "item_number": 68,
        "gap_id": INCREMENTAL_INDEXING_GAP_ID,
        "commercial_gap_ids": [INCREMENTAL_INDEXING_GAP_ID],
        "fingerprint": str(fingerprint_payload.get("fingerprint") or ""),
        "previous_fingerprint": str(reuse_plan.get("previous_fingerprint") or "") if reuse_plan else "",
        "current_fingerprint": str(reuse_plan.get("current_fingerprint") or fingerprint_payload.get("fingerprint") or ""),
        "resume_requested": bool(reuse_plan.get("resume_requested")) if reuse_plan else False,
        "resume_effective": bool(reuse_plan.get("resume_effective")) if reuse_plan else False,
        "reuse_disabled": reuse_disabled,
        "resume_disabled_reason": str(reuse_plan.get("resume_disabled_reason") or "") if reuse_plan else "",
        "reindex_recommendation": str(reuse_plan.get("reindex_recommendation") or "fresh-run-no-prior-fingerprint"),
        "counts": dict(reuse_plan.get("counts") or {}) if isinstance(reuse_plan.get("counts"), Mapping) else {},
        "decision_row_count": len(rows),
        "decision_row_head_hash": row_head_hash,
        "decision_rows": rows,
        "decision_policy": {
            "safe_to_reuse_outputs": bool(
                reuse_plan and reuse_plan.get("reindex_recommendation") == "safe-to-reuse-stage-outputs"
            ),
            "changed_source_disables_stage_reuse": reuse_disabled,
            "whole_stage_reuse_only": True,
            "row_level_delta_reindexing": False,
            "large_file_metadata_only_paths_are_not_content_complete": True,
        },
        "required_external_evidence": [
            "row-level per-file content-hash delta reindex validation",
            "large-case changed-source replay validation",
            "trusted incremental reuse manifest diff",
        ],
        "commercial_claim_allowed": False,
    }
    return {
        **manifest_core,
        "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest(),
    }


def build_incremental_indexing_validation_plan(
    fingerprint_payload: Mapping[str, object],
    *,
    manifest: Mapping[str, object],
    decision_manifest: Mapping[str, object],
    reuse_disabled: bool,
) -> dict[str, object]:
    summary = fingerprint_payload.get("summary") if isinstance(fingerprint_payload.get("summary"), Mapping) else {}
    content_policy = (
        fingerprint_payload.get("content_hash_policy")
        if isinstance(fingerprint_payload.get("content_hash_policy"), Mapping)
        else {}
    )

    def slot_hash(slot_core: Mapping[str, object]) -> str:
        return hashlib.sha256(json.dumps(dict(slot_core), sort_keys=True).encode("utf-8")).hexdigest()

    ready_slots: list[dict[str, object]] = []
    for slot_id, evidence_ref, evidence_hash, report_use in (
        (
            "incremental-input-fingerprint",
            "rapidtriage-run-fingerprint.json:fingerprint",
            str(fingerprint_payload.get("fingerprint") or ""),
            "Identifies the bounded source state used to permit or deny whole-stage reuse.",
        ),
        (
            "incremental-file-record-head-hash",
            "incremental_indexing_manifest.file_record_head_hash",
            str(manifest.get("file_record_head_hash") or ""),
            "Summarizes path/size/mtime/content-hash rows without embedding every row in reports.",
        ),
        (
            "incremental-content-hash-policy",
            "incremental_indexing_manifest.content_hash_policy_hash",
            str(manifest.get("content_hash_policy_hash") or ""),
            "Discloses that large files beyond the configured byte cap are metadata-only deltas.",
        ),
        (
            "incremental-reuse-plan",
            "incremental_indexing_manifest.reuse_plan_hash",
            str(manifest.get("reuse_plan_hash") or ""),
            "Shows whether the run is fresh, safe whole-stage reuse, or rebuild-required.",
        ),
        (
            "incremental-reuse-decision-rows",
            "incremental_reuse_decision_manifest.decision_row_head_hash",
            str(decision_manifest.get("decision_row_head_hash") or ""),
            "Hashes per-path reuse/rebuild decisions for reviewer traceability.",
        ),
        (
            "incremental-safety-rebuild-policy",
            "incremental_reuse_decision_manifest.decision_policy",
            hashlib.sha256(
                json.dumps(dict(decision_manifest.get("decision_policy") or {}), sort_keys=True).encode("utf-8")
            ).hexdigest(),
            "Confirms changed inputs force rebuild instead of stale-output reuse.",
        ),
    ):
        slot_core = {
            "slot_id": slot_id,
            "status": "ready" if evidence_hash else "ready-empty",
            "evidence_ref": evidence_ref,
            "evidence_hash": evidence_hash,
            "report_use": report_use,
        }
        ready_slots.append({**slot_core, "slot_hash": slot_hash(slot_core)})

    blocking_slots: list[dict[str, object]] = []
    for slot_id, blocker, required_evidence in (
        (
            "incremental-full-large-file-content-delta",
            "full-large-file-content-hash-delta-required",
            "Run evidence where files above the bounded content hash cap are fully hashed and selectively reindexed.",
        ),
        (
            "incremental-row-level-stage-delta",
            "row-level-stage-delta-reindex-required",
            "Parser/output evidence proving changed rows are updated without rebuilding unaffected rows.",
        ),
        (
            "incremental-trusted-reuse-manifest",
            "trusted-incremental-reuse-manifest-required",
            "Diff against an independent trusted reuse manifest for identical and changed inputs.",
        ),
        (
            "incremental-multi-million-file-replay",
            "multi-million-file-replay-validation-required",
            "Replay logs for unchanged and changed roots at large corpus scale.",
        ),
        (
            "incremental-case-db-dedup-validation",
            "case-db-stage-dedup-validation-required",
            "Case DB import evidence proving resumed runs do not duplicate indexed artifacts.",
        ),
        (
            "incremental-cross-platform-fingerprint-semantics",
            "cross-platform-fingerprint-semantics-required",
            "macOS, Windows, and Linux path/mtime/Unicode semantics comparison for identical evidence.",
        ),
    ):
        slot_core = {
            "slot_id": slot_id,
            "status": "blocking-commercial-grade",
            "blocker": blocker,
            "required_evidence": required_evidence,
        }
        blocking_slots.append({**slot_core, "slot_hash": slot_hash(slot_core)})

    plan_core = {
        "profile_version": INCREMENTAL_INDEXING_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 68,
        "gap_id": INCREMENTAL_INDEXING_GAP_ID,
        "commercial_gap_ids": [INCREMENTAL_INDEXING_GAP_ID],
        "fingerprint": str(fingerprint_payload.get("fingerprint") or ""),
        "incremental_indexing_manifest_hash": str(manifest.get("manifest_hash") or ""),
        "incremental_reuse_decision_manifest_hash": str(decision_manifest.get("manifest_hash") or ""),
        "content_hash_policy_hash": str(manifest.get("content_hash_policy_hash") or ""),
        "content_hash_policy_profile": str(content_policy.get("profile_version") or ""),
        "scanned_file_count": int(summary.get("scanned_file_count") or 0),
        "content_hashed_file_count": int(summary.get("content_hashed_file_count") or 0),
        "content_hash_skipped_file_count": int(summary.get("content_hash_skipped_file_count") or 0),
        "reuse_disabled": reuse_disabled,
        "row_level_delta_reindexing": False,
        "whole_stage_reuse_only": True,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": list(INCREMENTAL_INDEXING_REPORT_GRADE_BLOCKERS),
        "commercial_claim_allowed": False,
        "report_use_warning": (
            "Use this as evidence of bounded fingerprint-controlled whole-stage reuse only; "
            "do not describe it as content-complete row-level incremental indexing."
        ),
    }
    return {
        **plan_core,
        "validation_plan_hash": hashlib.sha256(json.dumps(plan_core, sort_keys=True).encode("utf-8")).hexdigest(),
    }


def incremental_file_records_head_hash(records: Sequence[object]) -> str:
    row_hashes: list[str] = []
    for record in records:
        if isinstance(record, Mapping):
            row_hashes.append(hashlib.sha256(json.dumps(dict(record), sort_keys=True).encode("utf-8")).hexdigest())
    return hashlib.sha256("\n".join(row_hashes).encode("ascii")).hexdigest()


def hash_incremental_file_content(
    path: Path,
    *,
    size_bytes: int,
    max_content_hash_bytes: int,
) -> tuple[str | None, str]:
    if max_content_hash_bytes <= 0:
        return None, "disabled"
    if size_bytes > max_content_hash_bytes:
        return None, "size-excluded"
    digest = hashlib.sha256()
    try:
        if collection_index.index_for(path) is not None:
            cached = collection_index.indexed_hashes(path, path.stat())
            if cached is not None:
                return cached["sha256"], "hashed"
        with collection_index.open_content(path) as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None, "error"
    return digest.hexdigest(), "hashed"


def incremental_fingerprint_content_hashed(payload: Mapping[str, object]) -> bool:
    """Return whether a fingerprint payload was built with content hashing.

    Fingerprints written before the ``hash_contents`` policy field existed
    always hashed file contents, so a missing flag means ``True``.
    """
    policy = (
        payload.get("content_hash_policy")
        if isinstance(payload.get("content_hash_policy"), Mapping)
        else {}
    )
    if "hash_contents" in policy:
        return bool(policy.get("hash_contents"))
    return not policy or int(policy.get("max_content_hash_bytes") or 0) > 0


def fingerprint_reuse_blockers(
    previous: Mapping[str, object],
    current: Mapping[str, object],
) -> list[str]:
    """Why ``previous`` cannot prove it read the same evidence bytes as ``current``.

    Reuse needs the same evidence identity (input path, kind, scan root,
    image file) and a content hash for every fingerprinted file on both
    sides; a metadata-only fingerprint, a truncated scan or a file above the
    hash cap cannot prove identity, so the outputs are collected again.
    """
    blockers: list[str] = []
    previous_identity = previous.get("evidence_identity")
    current_identity = current.get("evidence_identity")
    if not isinstance(previous_identity, Mapping) or not previous_identity:
        blockers.append("previous fingerprint records no evidence identity")
    elif not isinstance(current_identity, Mapping) or dict(previous_identity) != dict(current_identity):
        blockers.append("evidence identity changed (input path, input kind, scan root or image file)")
    for label, payload in (("previous", previous), ("current", current)):
        if not incremental_fingerprint_content_hashed(payload):
            blockers.append(f"{label} fingerprint has no content hashes")
            continue
        summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
        if summary.get("truncated"):
            blockers.append(f"{label} fingerprint scan was truncated")
        records = payload.get("files") if isinstance(payload.get("files"), list) else []
        unverified = sum(
            1 for record in records if isinstance(record, Mapping) and not str(record.get("sha256") or "")
        )
        if unverified:
            blockers.append(
                f"{label} fingerprint has {unverified} file(s) without a content hash "
                "(above the hash cap or unreadable)"
            )
    return blockers


def _valid_fingerprint_coverage(payload: Mapping[str, object]) -> bool:
    summary, files, policy = payload.get("summary"), payload.get("files"), payload.get("content_hash_policy")
    if not isinstance(summary, dict) or not isinstance(files, list) or not isinstance(policy, dict):
        return False
    if not isinstance(policy.get("max_content_hash_bytes"), int) or not isinstance(policy.get("hash_contents", True), bool):
        return False
    if summary.get("scanned_file_count") != len(files) or not isinstance(summary.get("truncated"), bool):
        return False
    for row in files:
        if not isinstance(row, dict) or not isinstance(row.get("relative_path"), str):
            return False
        if "relative_path_exact" in row:
            exact = row["relative_path_exact"]
            if not isinstance(exact, str) or exact.replace("\\", "/") != row["relative_path"]:
                return False
        digest = row.get("sha256")
        if row.get("hash_status") == "hashed":
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                return False
        elif digest is not None or row.get("hash_status") not in ("disabled", "size-excluded", "error"):
            return False
    return True


def compare_replay_input_fingerprint(
    replay_of: Mapping[str, object], current: Mapping[str, object],
) -> dict[str, object]:
    """Compare the bounded input scan to the fingerprint bytes covered by the original audit."""
    result: dict[str, object] = {"status": "unavailable", "original": None, "current": current["fingerprint"], "reasons": []}
    expected = replay_of.get("fingerprint_file_sha256")
    if not expected or not replay_of.get("output_dir"):
        return {**result, "reasons": ["Original audit has no unique fingerprint file SHA-256 or location."]}
    path = Path(str(replay_of["output_dir"])) / "rapidtriage-run-fingerprint.json"
    try:
        if not path.is_file():
            return {**result, "reasons": ["Original fingerprint file is missing or unreadable."]}
        limit = reusable_json_max_bytes()
        with path.open("rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            if limit and size > limit:
                return {**result, "reasons": ["Original fingerprint exceeds the JSON read limit."]}
            data = handle.read(size + 1)
            if len(data) != size:
                return {**result, "reasons": ["Original fingerprint file changed during the read."]}
        if hashlib.sha256(data).hexdigest() != expected:
            return {**result, "reasons": ["Original fingerprint file SHA-256 differs from the audit."]}
        previous = json.loads(data)
    except (OSError, ValueError) as exc:
        return {**result, "reasons": [f"Cannot read the original fingerprint: {exc}"]}
    if not isinstance(previous, dict) or previous.get("command") != "run-fingerprint":
        return {**result, "reasons": ["Original file contains no run fingerprint."]}
    digest = previous.get("fingerprint")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return {**result, "reasons": ["Original file contains no valid fingerprint digest."]}

    result["original"] = digest
    if not _valid_fingerprint_coverage(previous):
        return {**result, "status": "inconclusive", "reasons": ["Original fingerprint coverage is incomplete."]}
    reasons = fingerprint_reuse_blockers(previous, current)
    before, after = previous["files"], current["files"]
    if digest != current["fingerprint"]:
        status = "different"
    elif len(before) != len(after) or any(
        old["relative_path"] != new["relative_path"]
        or ("relative_path_exact" in old and old["relative_path_exact"] != new["relative_path_exact"])
        for old, new in zip(before, after)
    ):
        # The aggregate lowercases names and treats literal POSIX backslashes as separators.
        reasons.append("Recorded relative paths differ.")
        status = "different"
    else:
        if any("relative_path_exact" not in row and "/" in row["relative_path"] for row in before):
            reasons.append("Original fingerprint normalized path separators and cannot establish exact names.")
        status = "inconclusive" if reasons else "match"
    return {**result, "status": status, "reasons": reasons}


def incremental_fingerprints_equivalent(
    previous: Mapping[str, object],
    current: Mapping[str, object],
) -> bool:
    """True only when both fingerprints prove the same evidence and the same source bytes."""
    if fingerprint_reuse_blockers(previous, current):
        return False
    previous_digest = str(previous.get("fingerprint") or "")
    return bool(previous_digest) and previous_digest == str(current.get("fingerprint") or "")


def build_incremental_reuse_plan(
    previous_fingerprint: Mapping[str, object],
    current_fingerprint: Mapping[str, object],
    *,
    resume_requested: bool,
    resume_effective: bool,
    resume_disabled_reason: str,
) -> dict[str, object]:
    identity_blockers = fingerprint_reuse_blockers(previous_fingerprint, current_fingerprint)
    previous_files = incremental_file_record_index(previous_fingerprint)
    current_files = incremental_file_record_index(current_fingerprint)
    added = sorted(path for path in current_files if path not in previous_files)
    removed = sorted(path for path in previous_files if path not in current_files)
    changed: list[str] = []
    unchanged: list[str] = []
    metadata_only: list[str] = []
    for path in sorted(set(previous_files).intersection(current_files)):
        previous = previous_files[path]
        current = current_files[path]
        previous_hash = str(previous.get("sha256") or "")
        current_hash = str(current.get("sha256") or "")
        if previous_hash and current_hash:
            if previous_hash == current_hash:
                unchanged.append(path)
            else:
                changed.append(path)
            continue
        metadata_changed = (
            int(previous.get("size_bytes") or 0) != int(current.get("size_bytes") or 0)
            or int(previous.get("mtime_ns") or 0) != int(current.get("mtime_ns") or 0)
        )
        if metadata_changed:
            changed.append(path)
            metadata_only.append(path)
        else:
            unchanged.append(path)
            metadata_only.append(path)
    return {
        "profile_version": "incremental-reuse-plan-v1",
        "commercial_gap_ids": [INCREMENTAL_INDEXING_GAP_ID],
        "resume_requested": resume_requested,
        "resume_effective": resume_effective,
        "resume_disabled_reason": resume_disabled_reason,
        "previous_fingerprint": str(previous_fingerprint.get("fingerprint") or ""),
        "current_fingerprint": str(current_fingerprint.get("fingerprint") or ""),
        "counts": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": len(unchanged),
            "metadata_only": len(metadata_only),
        },
        "added": added[:200],
        "removed": removed[:200],
        "changed": changed[:200],
        "metadata_only": metadata_only[:200],
        "unchanged_sample": unchanged[:50],
        "identity_blockers": identity_blockers,
        "reindex_recommendation": (
            "rebuild-all-stages-identity-unproven"
            if identity_blockers
            else "rebuild-affected-stages"
            if added or removed or changed
            else "safe-to-reuse-stage-outputs"
        ),
        "ready_for_commercial_claim": False,
        "blockers": [
            "stage outputs are still reused/rebuilt as whole JSON stages, not rewritten at row-level deltas",
            "files above content_hash_policy.max_content_hash_bytes cannot prove identity and disable whole-stage reuse",
            INCREMENTAL_TRUSTED_DIFF_BLOCKER_68,
        ],
    }


def incremental_file_record_index(fingerprint_payload: Mapping[str, object]) -> dict[str, Mapping[str, object]]:
    return fingerprint_file_index(fingerprint_payload)


def incremental_indexing_assessment(
    *,
    scanned_files: int,
    max_files: int,
    truncated: bool,
    content_hashed_files: int = 0,
    content_skipped_files: int = 0,
    manifest_hash: str = "",
    decision_manifest_hash: str = "",
    validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    plan = validation_plan or {}
    validation_plan_hash = str(plan.get("validation_plan_hash") or "")
    ready_slot_count = int(plan.get("ready_slot_count") or 0)
    blocking_slot_count = int(plan.get("blocking_slot_count") or 0)
    return {
        "component": "incremental-indexing",
        "status": "fingerprint-based-reuse-enabled",
        "commercial_gap_ids": [INCREMENTAL_INDEXING_GAP_ID],
        "scanned_file_count": scanned_files,
        "fingerprint_max_files": max_files,
        "fingerprint_truncated": truncated,
        "content_hashed_file_count": content_hashed_files,
        "content_hash_skipped_file_count": content_skipped_files,
        "incremental_indexing_manifest_hash": manifest_hash,
        "incremental_reuse_decision_manifest_hash": decision_manifest_hash,
        "incremental_indexing_report_grade_validation_plan_hash": validation_plan_hash,
        "report_grade_ready_slot_count": ready_slot_count,
        "report_grade_blocking_slot_count": blocking_slot_count,
        "ready_for_court_report": False,
        "blockers": [
            "large-files-above-content-hash-policy-are-recollected-not-reused",
            "changed-source-disables-stage-reuse-instead-of-row-level-incremental-reindex",
            "case-db-deduplication-and-reindex-policy-require-large-corpus-validation",
            INCREMENTAL_TRUSTED_DIFF_BLOCKER_68,
            *INCREMENTAL_INDEXING_REPORT_GRADE_BLOCKERS,
        ],
        "recommended_validation": [
            "Preserve rapidtriage-run-fingerprint.json with resumed run outputs.",
            "Rebuild outputs when the fingerprint changes or when bounded fingerprint truncation is unacceptable.",
            "Attach an independent reuse-manifest diff and multi-million-file replay before making a commercial-grade incremental-indexing claim.",
            "Treat row-level delta reuse as unimplemented until parser output rows can be selectively updated with trusted validation.",
        ],
        "commercial_uplift_evidence": performance_commercial_uplift_evidence(
            item_number=68,
            validation_ids=[
                "input fingerprint emitted",
                "path/size/mtime metadata captured",
                "bounded per-file content hashes captured",
                "incremental indexing report-grade validation plan emitted",
                "incremental indexing report-grade ready slots emitted",
                "per-file reindex limitation warning",
            ],
            large_data_controls=[
                "bounded per-file SHA-256 records allow changed-file reuse planning",
                "scan counts and fingerprint truncation status are visible",
                "changed-source reuse behavior is safety-first rebuild rather than silent reuse",
                "report-grade validation slots separate usable whole-stage reuse evidence from commercial-grade row-level delta requirements",
            ],
            external_validation=[
                "full content-hash delta index and large-case validation remain required",
                "row-level stage delta reindex validation remains required",
                "case-db deduplication validation remains required",
                INCREMENTAL_TRUSTED_DIFF_BLOCKER_68,
            ],
        ),
        "core_accuracy_gates": incremental_indexing_core_accuracy_gates(
            scanned_files=scanned_files,
            max_files=max_files,
            truncated=truncated,
            fingerprint="assessment",
            reuse_disabled=False,
            content_hashed_files=content_hashed_files,
            manifest_hash=manifest_hash,
            decision_manifest_hash=decision_manifest_hash,
            validation_plan=plan,
        ),
    }


def build_incremental_indexing_trusted_diff(
    rapid_fingerprint: Mapping[str, object],
    trusted_fingerprint: Mapping[str, object],
    *,
    trusted_tool: str = "incremental-reuse-manifest",
) -> dict[str, object]:
    rapid_value = incremental_fingerprint_diff_value(rapid_fingerprint)
    trusted_value = incremental_fingerprint_diff_value(trusted_fingerprint)
    mismatched = [
        {"field": key, "rapid": rapid_value[key], "trusted": trusted_value[key]}
        for key in sorted(set(rapid_value).union(trusted_value))
        if rapid_value.get(key) != trusted_value.get(key)
    ]
    status = "pass" if not mismatched else "fail"
    return {
        "profile": "incremental-indexing-trusted-reuse-diff-v1",
        "item_number": 68,
        "trusted_tool": trusted_tool,
        "status": status,
        "mismatched": mismatched,
        "commercial_gap_ids": [INCREMENTAL_INDEXING_GAP_ID],
        "commercial_claim_allowed": status == "pass",
    }


def incremental_fingerprint_diff_value(item: Mapping[str, object]) -> dict[str, object]:
    summary = item.get("summary") if isinstance(item.get("summary"), Mapping) else {}
    manifest = item.get("incremental_indexing_manifest") if isinstance(item.get("incremental_indexing_manifest"), Mapping) else {}
    decision_manifest = (
        item.get("incremental_reuse_decision_manifest")
        if isinstance(item.get("incremental_reuse_decision_manifest"), Mapping)
        else {}
    )
    return {
        "fingerprint": str(item.get("fingerprint") or ""),
        "scanned_file_count": int(summary.get("scanned_file_count") or 0),
        "total_size_bytes": int(summary.get("total_size_bytes") or 0),
        "truncated": bool(summary.get("truncated")),
        "file_record_head_hash": str(manifest.get("file_record_head_hash") or ""),
        "incremental_manifest_hash": str(manifest.get("manifest_hash") or ""),
        "reuse_decision_manifest_hash": str(decision_manifest.get("manifest_hash") or ""),
        "reuse_decision_row_head_hash": str(decision_manifest.get("decision_row_head_hash") or ""),
    }


def incremental_indexing_core_accuracy_gates(
    *,
    scanned_files: int,
    max_files: int,
    truncated: bool,
    fingerprint: str,
    reuse_disabled: bool,
    content_hashed_files: int = 0,
    manifest_hash: str = "",
    decision_manifest_hash: str = "",
    validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["input fingerprint emitted", "path/size/mtime metadata captured", "per-file reindex limitation warning"]
    if content_hashed_files:
        satisfied.append("bounded per-file content hashes captured")
    if manifest_hash:
        satisfied.append("incremental indexing manifest hash emitted")
    if decision_manifest_hash:
        satisfied.append("reuse decision manifest emitted")
    plan = validation_plan or {}
    validation_plan_hash = str(plan.get("validation_plan_hash") or "")
    ready_slot_count = int(plan.get("ready_slot_count") or 0)
    blocking_slot_count = int(plan.get("blocking_slot_count") or 0)
    if validation_plan_hash:
        satisfied.append("incremental indexing report-grade validation plan emitted")
    if ready_slot_count:
        satisfied.append("incremental indexing report-grade ready slots emitted")
    if reuse_disabled:
        satisfied.append("changed-source reuse disabled")
    if truncated or max_files:
        satisfied.append("truncation disclosure")
    evidence_refs = [
        f"fingerprint:{fingerprint}",
        f"scanned_file_count:{scanned_files}",
        f"max_files:{max_files}",
        f"truncated:{truncated}",
        f"content_hashed_files:{content_hashed_files}",
    ]
    if manifest_hash:
        evidence_refs.append(f"incremental_manifest_hash:{manifest_hash}")
    if decision_manifest_hash:
        evidence_refs.append(f"reuse_decision_manifest_hash:{decision_manifest_hash}")
    if validation_plan_hash:
        evidence_refs.append(f"incremental_report_grade_validation_plan_hash:{validation_plan_hash}")
        evidence_refs.append(f"incremental_report_grade_ready_slots:{ready_slot_count}")
        evidence_refs.append(f"incremental_report_grade_blocking_slots:{blocking_slot_count}")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted incremental reuse diff pass")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    return [
        build_accuracy_gate(
            68,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]
