"""Documents, archives, sticky notes, local model files and desktop AI stores of any platform."""

from __future__ import annotations

from .._shared import read_prefix, sha256_text
from .archive import collect_archive_inventory
from .documents import collect_document_metadata_risk
from .local_llm import collect_local_llm_inventory, infer_local_llm_product
from .pdf import pdf_date_to_iso
from .provider import GenericDocumentArtifactProvider
from .sticky_notes import collect_sticky_notes
from .values import filetime_to_iso

__all__ = [
    "GenericDocumentArtifactProvider",
    "collect_archive_inventory",
    "collect_document_metadata_risk",
    "collect_local_llm_inventory",
    "collect_sticky_notes",
    "filetime_to_iso",
    "infer_local_llm_product",
    "pdf_date_to_iso",
    "read_prefix",
    "sha256_text",
]
