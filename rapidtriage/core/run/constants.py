"""Run-mode constants and limits."""

from __future__ import annotations

from ..ai_agent_kinds import AI_AGENT_LABELS
from ..collection_index import FINGERPRINT_HASH_LIMIT
from ..extract import SUPPORTED_DOC_KINDS

__all__ = [
    "CROSS_PLATFORM_SYSTEM_ARTIFACT_KINDS",
    "DEFAULT_INCREMENTAL_HASH_MAX_BYTES",
    "DEFAULT_REUSABLE_JSON_MAX_BYTES",
    "GENERAL_FORENSIC_ARTIFACT_KINDS",
    "IMPLEMENTED_RUN_MODES",
    "MEMORY_CAP_ENV",
    "REUSABLE_JSON_MAX_BYTES_ENV",
    "RUN_DOC_EXTRACT_KINDS",
    "SUPPORTED_RUN_MODES",
    "WINDOWS_FORENSIC_ARTIFACT_KINDS",
]


SUPPORTED_RUN_MODES: tuple[str, ...] = ("seizure", "fraud", "hacking", "recovery")
IMPLEMENTED_RUN_MODES = set(SUPPORTED_RUN_MODES)
RUN_DOC_EXTRACT_KINDS = SUPPORTED_DOC_KINDS
GENERAL_FORENSIC_ARTIFACT_KINDS = (
    "browser",
    # R5 L3: BitTorrent clients / .torrent / eMule (artifacts/p2p.py).
    "p2p",
    *AI_AGENT_LABELS,
    "recent-files",
    "email",
    "cloud-export",
    "cloud-sync",
    "mobile-export",
    "kakaotalk-macos",
    "kakaotalk-windows",
    "android-apk",
    "media-image",
    "generic-documents",
    "memory-volatility",
    "kakaotalk-memory",
    "synthetic-media",
)
WINDOWS_FORENSIC_ARTIFACT_KINDS = (
    "windows-os-account",
    "eventlog",
    "windows-search-index",
    "windows-remote-access",
    "windows-messenger",
    # R5 L1: communication and media apps
    "email-clients",
    "media-player",
    "windows-phone-link",
    "windows-execution",
    "windows-registry",
    "windows-shellbags",
    "windows-prefetch",
    "windows-filesystem",
    "windows-system",
)
CROSS_PLATFORM_SYSTEM_ARTIFACT_KINDS = (
    "linux-system",
    "linux-journald",
    "macos-system",
    "macos-knowledgec",
    "macos-unified-log",
)
MEMORY_CAP_ENV = "RAPIDTRIAGE_MEMORY_CAP_BYTES"
REUSABLE_JSON_MAX_BYTES_ENV = "RAPIDTRIAGE_REUSABLE_JSON_MAX_BYTES"
DEFAULT_INCREMENTAL_HASH_MAX_BYTES = FINGERPRINT_HASH_LIMIT
DEFAULT_REUSABLE_JSON_MAX_BYTES = 4 * 1024 * 1024 * 1024
