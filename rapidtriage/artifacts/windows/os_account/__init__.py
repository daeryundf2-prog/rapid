"""Windows local accounts, groups, privileges and services from user profiles, .reg exports and SAM hives."""

from __future__ import annotations

from ..._shared import file_hashes, parse_hex_bytes
from .provider import WindowsOsAccountProvider, collect_registry_export_hints
from .risk import HIGH_RISK_PRIVILEGES, privilege_risk_flags
from .sam_values import decode_sam_binary_field
from .trusted_diff import build_os_account_trusted_diff
from .values import decode_reg_export, decode_sid

__all__ = [
    "HIGH_RISK_PRIVILEGES",
    "WindowsOsAccountProvider",
    "build_os_account_trusted_diff",
    "collect_registry_export_hints",
    "decode_reg_export",
    "decode_sam_binary_field",
    "decode_sid",
    "file_hashes",
    "parse_hex_bytes",
    "privilege_risk_flags",
]
