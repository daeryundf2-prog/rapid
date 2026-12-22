"""Collect artifact providers into per-kind payloads and hoisted row files."""

from __future__ import annotations

from ...artifacts import get_artifact_collector
from ..artifact_profiles import PROFILES_PAYLOAD_KEY
from .collection import (
    SUPPORTED_ARTIFACT_KINDS,
    ArtifactCollectionError,
    resolve_collector_options,
    run_artifact_collection,
)
from .payload import (
    finalize_artifact_payload,
    materialize_artifact_payload,
    media_hash_audit_files,
    write_artifact_records_jsonl,
)
from .provider_pump import _ProviderPump
from .row_checks import (
    MAX_ROW_PARSER_ERRORS_LISTED,
    UNREADABLE_PARTIAL_STATUS,
    checked_artifact_row,
    count_parser_errors,
    observe_parser_error_row,
)
from .row_kernels import _dump_row, _native_row_kernels, _row_dumper
from .streaming import (
    _shallow_row,
    stream_artifact_collection,
)

__all__ = [
    "MAX_ROW_PARSER_ERRORS_LISTED",
    "PROFILES_PAYLOAD_KEY",
    "SUPPORTED_ARTIFACT_KINDS",
    "UNREADABLE_PARTIAL_STATUS",
    "ArtifactCollectionError",
    "_ProviderPump",
    "_dump_row",
    "_native_row_kernels",
    "_row_dumper",
    "_shallow_row",
    "checked_artifact_row",
    "count_parser_errors",
    "finalize_artifact_payload",
    "get_artifact_collector",
    "materialize_artifact_payload",
    "media_hash_audit_files",
    "observe_parser_error_row",
    "resolve_collector_options",
    "run_artifact_collection",
    "stream_artifact_collection",
    "write_artifact_records_jsonl",
]
