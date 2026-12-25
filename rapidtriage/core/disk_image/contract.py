"""Constants, runner types, and the error of the RAW/split image workflow."""

from __future__ import annotations

RAW_IMAGE_SUFFIXES = (".dd", ".raw", ".img", ".001", ".000", ".0000", ".0001", ".00001", ".ima")
RAW_IMAGE_REQUIRED_TOOLS = ("mmls", "tsk_recover")
RAW_IMAGE_STAGE_CHECKPOINT_VERSION = "raw-image-stage-checkpoint-v2"


class DiskImageExtractionError(RuntimeError):
    """Raised when a disk image cannot be recovered into a triageable folder."""
