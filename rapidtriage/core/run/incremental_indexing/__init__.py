"""Run input fingerprinting and incremental reuse decisions."""

from __future__ import annotations

from .comparison import (
    build_incremental_reuse_plan,
    compare_replay_input_fingerprint,
    fingerprint_reuse_blockers,
    incremental_file_record_index,
    incremental_fingerprint_content_hashed,
    incremental_fingerprints_equivalent,
)
from .fingerprint import (
    build_run_evidence_identity,
    build_run_input_fingerprint,
    hash_incremental_file_content,
)
from .stage_json import (
    STAGE_REUSE_PROFILE_VERSION,
    build_stage_reuse_binding,
    load_or_build_json,
    load_reusable_json,
    other_build_producer,
    reusable_json_max_bytes,
    stage_reuse_binding_matches,
)

__all__ = [
    "STAGE_REUSE_PROFILE_VERSION",
    "build_incremental_reuse_plan",
    "build_run_evidence_identity",
    "build_run_input_fingerprint",
    "build_stage_reuse_binding",
    "compare_replay_input_fingerprint",
    "fingerprint_reuse_blockers",
    "hash_incremental_file_content",
    "incremental_file_record_index",
    "incremental_fingerprint_content_hashed",
    "incremental_fingerprints_equivalent",
    "load_or_build_json",
    "load_reusable_json",
    "other_build_producer",
    "reusable_json_max_bytes",
    "stage_reuse_binding_matches",
]
