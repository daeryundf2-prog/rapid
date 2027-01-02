"""Per-artifact-type profiles: hoist constant blocks out of artifact records.

Collectors attach the same governance/validation boilerplate (commercial
uplift evidence, accuracy gates, validation matrices, review profiles, ...)
to every record of an ``artifact_type``. Serializing it per record dominated
run output size (``docs/plans/run-pipeline-mitigations-2026-10-09.md`` §5-A,
§7 I11). ``hoist_constant_blocks`` moves the parts of those blocks that are
identical across every record of a type into one profile entry:

- a ``details`` key whose value is identical in every record of the type is
  moved whole into ``profiles[artifact_type]["details"][key]``;
- when the values are all objects (or equal-length arrays of objects) the
  *constant parts* are hoisted recursively and each record keeps only its
  varying residue (e.g. per-record check results, source references);
- the ``artifact_record`` envelope is hoisted the same way into
  ``profiles[artifact_type]["artifact_record"]``.

Records that lost anything carry ``profile_ref: <artifact_type>``.
``expand_profile`` deep-merges the profile template back under the residue
and is the exact inverse (field sets and values round-trip; only key order
may differ). Varying leaves are never hoisted, and identity keys (paths,
hashes, timestamps, counts) are never candidates.

This module also hosts the list-cap helper providers use to bound
per-record candidate lists (§7 I12).
"""

from __future__ import annotations

from .expansion import _merge, _merge_shared, decoded_details, expand_profile
from .hoist_rules import (
    _MISSING,
    ENVELOPE_KEY,
    PROFILE_REF_KEY,
    PROFILES_PAYLOAD_KEY,
    _any_key,
    cap_list_field,
    is_hoistable_detail_key,
    is_hoistable_scalar_key,
)
from .hoisting import _split, hoist_constant_blocks
from .output_rows import (
    MissingRecordsError,
    iter_artifact_output_row_views,
    iter_artifact_output_rows,
    iter_numbered_records,
    iter_payload_records,
    payload_record_count,
    payload_row_kernels,
    read_artifact_output_head,
    read_payload_record,
    read_payload_records,
    resolve_records_path,
)
from .streaming import (
    StreamingProfileBuilder,
    _common,
    _residue,
    _strip_level,
    _TemplateTracker,
)

__all__ = [
    "ENVELOPE_KEY",
    "PROFILES_PAYLOAD_KEY",
    "PROFILE_REF_KEY",
    "_MISSING",
    "MissingRecordsError",
    "StreamingProfileBuilder",
    "_TemplateTracker",
    "_any_key",
    "_common",
    "_merge",
    "_merge_shared",
    "_residue",
    "_split",
    "_strip_level",
    "cap_list_field",
    "decoded_details",
    "expand_profile",
    "hoist_constant_blocks",
    "is_hoistable_detail_key",
    "is_hoistable_scalar_key",
    "iter_artifact_output_row_views",
    "iter_artifact_output_rows",
    "iter_numbered_records",
    "iter_payload_records",
    "payload_record_count",
    "payload_row_kernels",
    "read_artifact_output_head",
    "read_payload_record",
    "read_payload_records",
    "resolve_records_path",
]
