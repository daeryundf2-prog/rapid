"""Adapter protocol and the evidence identification result."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol


class EvidenceAdapter(Protocol):
    name: str
    supported_suffixes: tuple[str, ...]

    def identify(self, source: Path) -> EvidenceAdapterResult:
        ...


@dataclass(frozen=True)
class EvidenceAdapterResult:
    adapter: str
    source_path: str
    detected_format: str
    supported: bool
    can_mount: bool
    can_extract: bool
    required_tools: list[str]
    missing_tools: list[str]
    message: str
    support_level: str
    scan_strategy: str
    next_actions: list[str]
    warnings: list[str]
    source_integrity: dict[str, object] | None = None
    tool_preflight: list[dict[str, object]] | None = None
    preflight_summary: dict[str, object] | None = None
    limitations: list[str] | None = None
    fallback_guidance: list[str] | None = None
    safety_notes: list[str] | None = None
    failure_guidance: dict[str, object] | None = None
    segment_set_profile: dict[str, object] | None = None
    split_set_profile: dict[str, object] | None = None
    virtual_disk_chain_profile: dict[str, object] | None = None
    container_export_profile: dict[str, object] | None = None
    verified_export_manifest_profile: dict[str, object] | None = None
    recommended_commands: dict[str, str] | None = None
    recovery_unlock_profile: dict[str, object] | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


