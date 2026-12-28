"""Load, stamp and validate stage outputs that --resume may reuse."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from ...hash_cache import HASH_ALGORITHMS
from ...native_engines import running_build
from ..constants import DEFAULT_REUSABLE_JSON_MAX_BYTES, REUSABLE_JSON_MAX_BYTES_ENV

STAGE_REUSE_PROFILE_VERSION = "stage-reuse-binding-v1"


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
    valid: Callable[[Mapping[str, object]], bool] | None = None,
    expected_command: str | None = None,
    required_keys: Sequence[str] = (),
    max_load_bytes: int | None = None,
    reuse_binding: Mapping[str, str] | None = None,
    same_producer: bool = True,
) -> tuple[dict[str, object], bool]:
    """Reuse ``path`` on ``resume`` when it is valid, else build it with ``producer``.

    With ``reuse_binding`` (``build_stage_reuse_binding``) a stored payload is
    reused only when it carries the same binding (same evidence, same
    content-hashed input fingerprint, same output-affecting options and,
    unless ``same_producer=False``, the same producing build), and a freshly
    built payload is stamped with it (``stage_reuse``).
    """
    if resume:
        payload = load_reusable_json(
            path,
            expected_command=expected_command,
            required_keys=required_keys,
            max_load_bytes=max_load_bytes,
            reuse_binding=reuse_binding,
            same_producer=same_producer,
        )
        if payload is not None and (valid is None or valid(payload)):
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
    same_producer: bool = True,
) -> dict[str, object] | None:
    """Valid stage payload at ``path`` or ``None``.

    ``reuse_binding`` must match the payload's ``stage_reuse`` stamp; with
    ``same_input=False`` (evidence-delta merges) the input fingerprint may
    differ but the evidence identity and options must still match. With
    ``same_producer=False`` another build may have written it
    (:func:`other_build_producer` tells).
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
    if reuse_binding is not None and not stage_reuse_binding_matches(
        payload, reuse_binding, same_input=same_input, same_producer=same_producer
    ):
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
    # A shortened but valid JSON list must not become the new baseline.
    # A legacy output without counts still follows its own binding checks.
    if payload.get("command") == "files":
        for member, count in (("candidates", "candidate_count"), ("inventory", "inventory_count")):
            rows = payload.get(member)
            if summary.get(count) is not None and (not isinstance(rows, list) or len(rows) != summary[count]):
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
        json.dumps(value, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8", "backslashreplace")
    ).hexdigest()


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
        **running_build(),
    }


def stage_reuse_binding_matches(
    payload: Mapping[str, object],
    binding: Mapping[str, str],
    *,
    same_input: bool = True,
    same_producer: bool = True,
) -> bool:
    stored = payload.get("stage_reuse")
    if not isinstance(stored, Mapping):
        return False
    keys = ["profile_version", "evidence_identity", "options"]
    if same_input:
        keys.append("input_fingerprint")
    if same_producer:
        keys.extend(running_build())
    return all(str(stored.get(key) or "") == str(binding.get(key) or "") and binding.get(key) for key in keys)


def other_build_producer(payload: Mapping[str, object]) -> dict[str, str] | None:
    """The build stamped on ``payload`` when it is not the running one (empty values: not recorded), else ``None``."""
    stored = payload.get("stage_reuse")
    if not isinstance(stored, Mapping):
        return None
    current = running_build()
    producer = {key: str(stored.get(key) or "") for key in current}
    return producer if producer != current else None
