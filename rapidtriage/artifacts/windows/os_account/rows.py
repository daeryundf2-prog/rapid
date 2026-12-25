"""The .reg provenance shared by the account rows."""

from __future__ import annotations

from collections.abc import Mapping

from ....core.models import ArtifactRecord
from .constants import PARSER_VERSION, PROVIDER_NAME


def reg_export_record(
    source_path: str,
    source_hashes: Mapping[str, str],
    index: int,
    fields: Mapping[str, object],
    *,
    artifact_type: str,
    parser: str,
    coverage_status: str = "mapped-reg-export",
) -> ArtifactRecord:
    """One row of a .reg export: the provenance keys first, then ``fields``."""
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=source_path,
        supported=True,
        details={
            "parser": parser,
            "parser_version": PARSER_VERSION,
            "coverage_status": coverage_status,
            "reportability": "review",
            "source_path": source_path,
            "source_format": "reg",
            "source_hashes": dict(source_hashes),
            "source_index": index,
            **fields,
        },
    )
