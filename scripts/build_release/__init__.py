"""Manifests, evidence plans and checksums written by build-release.py."""

from __future__ import annotations

from .auto_update import write_update_manifest
from .hashing import is_windows_bundle, verify_sha256s, write_sha256s
from .operations_gates import (
    build_operations_document_trusted_diff,
    operations_documents_core_accuracy_gates,
)
from .packaging_gates import (
    build_release_packaging_trusted_diff,
    release_packaging_core_accuracy_gate,
)
from .packaging_plan import write_packaging_plan
from .release_manifest import write_release_manifest

__all__ = [
    "build_operations_document_trusted_diff",
    "build_release_packaging_trusted_diff",
    "is_windows_bundle",
    "operations_documents_core_accuracy_gates",
    "release_packaging_core_accuracy_gate",
    "verify_sha256s",
    "write_packaging_plan",
    "write_release_manifest",
    "write_sha256s",
    "write_update_manifest",
]
