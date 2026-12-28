"""Compare two input fingerprints for reuse and replay."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping
from pathlib import Path

from ..constants import INCREMENTAL_INDEXING_GAP_ID, INCREMENTAL_TRUSTED_DIFF_BLOCKER_68
from .stage_json import reusable_json_max_bytes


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


def _image_copy_listed(payload: Mapping[str, object]) -> bool:
    summary, identity = payload.get("summary"), payload.get("evidence_identity")
    return (
        isinstance(summary, Mapping) and summary.get("image_copy_listing_complete") is True
        and isinstance(identity, Mapping) and bool(identity.get("source_parts"))
    )


def fingerprint_reuse_blockers(
    previous: Mapping[str, object],
    current: Mapping[str, object],
) -> list[str]:
    """Why ``previous`` cannot prove it read the same evidence bytes as ``current``.

    Reuse needs the same evidence identity (input path, kind, scan root,
    image file) and a content hash for every fingerprinted file on both
    sides; a metadata-only fingerprint, a truncated scan or a file above the
    hash cap cannot prove identity, so the outputs are collected again.

    The copy extracted from an image needs no content hash of each file: this tool makes it, in every run or
    once, from the image files that the identity names. A complete listing on both sides stands for the hashes.
    """
    blockers: list[str] = []
    previous_identity = previous.get("evidence_identity")
    current_identity = current.get("evidence_identity")
    if not isinstance(previous_identity, Mapping) or not previous_identity:
        blockers.append("previous fingerprint records no evidence identity")
    elif not isinstance(current_identity, Mapping) or dict(previous_identity) != dict(current_identity):
        blockers.append("evidence identity changed (input path, input kind, scan root or image file)")
    copy_listed = all(_image_copy_listed(payload) for payload in (previous, current))
    for label, payload in (("previous", previous), ("current", current)):
        if not incremental_fingerprint_content_hashed(payload):
            blockers.append(f"{label} fingerprint has no content hashes")
            continue
        summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
        if summary.get("truncated") and not copy_listed:
            blockers.append(f"{label} fingerprint scan was truncated")
        if unopened := summary.get("unopened_folder_count"):
            blockers.append(f"{label} fingerprint has {unopened} folder(s) that could not be opened")
        records = payload.get("files") if isinstance(payload.get("files"), list) else []
        unverified = sum(
            1
            for record in records
            if isinstance(record, Mapping)
            and not str(record.get("sha256") or "")
            and not (copy_listed and record.get("hash_status") == "size-excluded")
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
    if current.get("plan_status"):
        return {**result, "status": "inconclusive", "reasons": ["입력 지문 계산이 취소되어 원본과 비교하지 못했습니다. 재생을 다시 실행하세요."]}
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


def has_ambiguous_legacy_paths(payload: Mapping[str, object]) -> bool:
    return os.sep != "\\" and any(
        isinstance(row, Mapping) and "relative_path_exact" not in row and "/" in str(row.get("relative_path") or "")
        for row in payload.get("files") or ()
    )


def incremental_fingerprints_equivalent(
    previous: Mapping[str, object],
    current: Mapping[str, object],
) -> bool:
    """True only when both fingerprints prove the same evidence and the same source bytes."""
    if fingerprint_reuse_blockers(previous, current):
        return False
    previous_digest = str(previous.get("fingerprint") or "")
    if not previous_digest or previous_digest != str(current.get("fingerprint") or "") or has_ambiguous_legacy_paths(previous):
        return False
    before, after = previous.get("files") or [], current.get("files") or []
    return len(before) == len(after) and all(
        isinstance(old, Mapping) and isinstance(new, Mapping)
        and (old.get("relative_path_exact") or old.get("relative_path")) == (new.get("relative_path_exact") or new.get("relative_path"))
        for old, new in zip(before, after)
    )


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
            # WHY: an image over the file limit lists only its first evidence files; the digest covers all of them.
            if added or removed or changed or previous_fingerprint.get("fingerprint") != current_fingerprint.get("fingerprint")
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
    records = fingerprint_payload.get("files")
    return {
        str(record["relative_path"]): record
        for record in (records if isinstance(records, list) else [])
        if isinstance(record, Mapping) and record.get("relative_path")
    }
