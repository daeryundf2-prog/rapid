"""Inputs one E01/Ex01 extraction shares across its stages."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..image_parts import ImageParts
from .checkpoint import EARLIER_OUTPUT_PENDING
from .contract import E01_STAGE_CHECKPOINT_VERSION


@dataclass(frozen=True)
class ExtractionContext:
    source_path: Path
    stage: Path
    mount_dir: Path
    extract_dir: Path
    checkpoint_path: Path
    source_signature: dict[str, object]
    segment_set_profile: dict[str, object]
    image_parts: ImageParts
    requested_start_sector: int | None
    tool_preflight: list[dict[str, object]]
    missing_tools: list[str]
    command_history: list[dict[str, object]]
    # WHY: start sector of the partition whose evidence files an earlier extraction left in extract_dir.
    earlier_start_sector: int | None = None
    # WHY: the tool whose evidence copies have to leave extract_dir before Sleuth Kit writes there; "" for none.
    earlier_output: str = ""

    def checkpoint_payload(self, **fields: object) -> dict[str, object]:
        """A checkpoint of a run that has not completed yet, with the run's own ``fields``."""
        return {
            "profile_version": E01_STAGE_CHECKPOINT_VERSION,
            "source_signature": self.source_signature,
            "requested_start_sector": self.requested_start_sector,
            "earlier_start_sector": self.earlier_start_sector,
            "segment_set_profile": self.segment_set_profile,
            "completed": False,
            "resume_ready": False,
            **({EARLIER_OUTPUT_PENDING: self.earlier_output} if self.earlier_output else {}),
            **fields,
        }
