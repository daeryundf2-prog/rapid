"""Kind runners for the analysis workbench (plan P1 §3.2).

Every runner calls an existing core function and only adapts its output to
``<kind>-row`` records, progress units and cancellation checks:

* ``carve`` -- ``core.carving`` (signature selection + ``_scan_source``, the
  same per-file scan ``run_bounded_carving`` uses), one source file per unit;
* ``vsc-discover`` / ``vsc-compare`` / ``vsc-extract`` -- ``core.vsc``;
* ``ntfs-meta`` -- ``core.ntfs_metadata.extract_ntfs_metadata`` (Sleuth Kit, or the built-in reader without it)
  and the native ``parse_mft_record_headers`` / ``parse_usn_record_scan``
  parsers plus ``resolve_mft_bounded_path`` for full paths;
* ``ocr-batch`` -- the ``pytesseract`` + ``imread_unicode_safe`` engine the
  search OCR path uses; results are reused by the image viewer
  (``find_ocr_result``);
* ``memory-import`` -- ``MemoryVolatilityProvider.collect`` on a directory;
* ``cross-case`` -- ``core.cross_case.correlate_case_databases`` over run
  case databases;
* ``search-index`` -- ``core.search_index.build.build_search_index`` (the run's
  ``rapidtriage-search.db``; full or incremental per analysis);
* ``triage-flags`` -- ``core.triage_rules.engine.run_triage_flags`` (특이사항
  rules over the run's outputs into ``flags.jsonl`` + ``summary.json``; one
  progress unit per row source);
* ``derived`` -- ``core.derived.engine.run_derived`` (통합 보기 tables
  ``<table>.jsonl`` + ``summary.json`` from the catalogue's semantic column tags;
  one progress unit per row source);
* ``url-carve`` -- ``core.url_carving.scan_url_source`` (R5 L3: ``http(s)://`` URLs in
  ASCII / UTF-16LE from page files, unallocated-space dumps and memory dumps; URL only,
  never page bodies; ``carved-url-candidate`` rows with the URL class; one unit per file). R6 S2:
  the ``image-unallocated`` source reads the NTFS free clusters of a disk image
  (``core.ntfs_unalloc``; one more unit), and ``ntfs-meta`` also extracts ``$Boot`` and writes one
  ``ntfs-volume-information`` row (``core.ntfs_volume``).
"""

from __future__ import annotations

from ....core.carving import _scan_source
from ..jsonl_records import iter_jsonl_records
from .base import CANCEL_CHECK_EVERY, run_output_pruner
from .cross_case import cross_case_eligibility
from .ntfs_inputs import _sibling_boot_check, raw_mft_record_size
from .ntfs_meta import (
    MFT_MAX_PARSE_RECORDS,
    NTFS_EXTRACTOR,
    _ntfs_source_in_use_counts,
    mismatch_reference_time,
)
from .ntfs_parse import (
    MFT_CHUNK_RECORDS,
    USN_WINDOW_BYTES,
    USN_WINDOW_OVERLAP,
    _NodeView,
    ntfs_cluster_size,
    parse_mft_file,
    parse_usn_file,
)
from .ocr import (
    OCR_ENGINE_LOADER,
    OCR_ENGINE_MISSING_MESSAGE,
    OCR_ROW_FAILED_PREFIX,
    OCR_ROW_REASONS,
    find_ocr_result,
    korean_ocr_row_details,
    ocr_engine_error,
)
from .registry import ARTIFACT_EXPORT_KIND, KIND_RUNNERS
from .row_titles import analysis_kind_label, analysis_row_title
from .url_carve import UrlCarveOptions
from .vsc import reject_output_in_evidence

__all__ = [
    "ARTIFACT_EXPORT_KIND",
    "CANCEL_CHECK_EVERY",
    "KIND_RUNNERS",
    "MFT_CHUNK_RECORDS",
    "MFT_MAX_PARSE_RECORDS",
    "NTFS_EXTRACTOR",
    "OCR_ENGINE_LOADER",
    "OCR_ENGINE_MISSING_MESSAGE",
    "OCR_ROW_FAILED_PREFIX",
    "OCR_ROW_REASONS",
    "USN_WINDOW_BYTES",
    "USN_WINDOW_OVERLAP",
    "UrlCarveOptions",
    "_NodeView",
    "_ntfs_source_in_use_counts",
    "_scan_source",
    "_sibling_boot_check",
    "analysis_kind_label",
    "analysis_row_title",
    "cross_case_eligibility",
    "find_ocr_result",
    "iter_jsonl_records",
    "korean_ocr_row_details",
    "mismatch_reference_time",
    "ntfs_cluster_size",
    "ocr_engine_error",
    "parse_mft_file",
    "parse_usn_file",
    "raw_mft_record_size",
    "reject_output_in_evidence",
    "run_output_pruner",
]
