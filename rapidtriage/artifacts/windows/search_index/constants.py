"""Windows Search paths, capability blocks, blockers and table markers."""

from __future__ import annotations

from ..._export_tables import TABLE_SUFFIXES

PARSER_VERSION = "windows-search-index-import-v11"
PROVIDER_NAME = "windows-search-index"
SEARCH_EDB_PATH = ("ProgramData", "Microsoft", "Search", "Data", "Applications", "Windows", "Windows.edb")
SEARCH_DB_PATH = ("ProgramData", "Microsoft", "Search", "Data", "Applications", "Windows", "Windows.db")
SUPPORTED_EXPORT_SUFFIXES = {".csv", ".json", ".jsonl", ".ndjson"} | TABLE_SUFFIXES
EXPORT_HINTS = ("windows.edb", "windows-search", "searchindex", "search-index", "edbexport", "winsearch")
WINDOWS_SEARCH_EDB_BLOCKERS = [
    "native-ese-catalog-decoding-required",
    "windows-search-table-schema-decoding-required",
    "row-level-path-url-content-decoding-required",
    "row-level-timestamp-and-deleted-state-validation-required",
    "windows-edb-trusted-parser-diff-required",
]
WINDOWS_SEARCH_TRUSTED_TOOLS = {
    "esentutl",
    "libesedb",
    "esedbexport",
    "winsearchdbanalyzer",
    "windowssearch",
    "windows-search",
    "velociraptor",
}
QC_PREP_WINDOWS_EDB_ITEM = 26
WINDOWS_SEARCH_CAPABILITIES = {
    "csv_json_export_import": True,
    "ese_header_probe": True,
    "native_string_pivots": True,
    "native_page_map_triage": True,
    "page_level_marker_correlation": True,
    "table_family_marker_detection": True,
    "content_candidate_string_scan": True,
    "native_ese_catalog_decode": True,
    "native_table_schema_decode": True,
    "native_row_level_decode": True,
    "native_deleted_state_decode": False,
    "native_timestamp_decode": False,
    "native_space_tree_decode": False,
    "native_long_value_tree_decode": False,
    "windows_db_sqlite_inventory": True,
    "windows_db_row_samples": True,
}
SUSPICIOUS_TERMS = ("powershell", "cmd.exe", "rundll32", "regsvr32", "wmic", "certutil")
WINDOWS_SEARCH_DB_BLOCKERS = [
    "windows-db-table-semantic-mapping-required",
    "windows-db-property-store-decoding-required",
    "windows-edb-trusted-parser-diff-required",
]
WINDOWS_EDB_TRUSTED_DIFF_COMPARE_FIELDS = [
    "artifact_type",
    "path",
    "url",
    "content",
    "deleted_state",
    "deleted_state_semantics",
    "table",
    "table_family_candidates",
    "timestamp",
    "timestamp_semantics",
    "page_index",
    "page_offset",
    "page_sha256",
    "source_format",
    "edb_semantics_warning",
]
WINDOWS_EDB_TRUSTED_DIFF_REQUIRED_FIELDS = [
    "source_format",
    "path_or_url_or_content",
    "deleted_state_semantics",
    "timestamp_semantics",
    "edb_semantics_warning",
]
WINDOWS_SEARCH_ANALYST_REVIEW_CATALOG = {
    "windows-search-index-entry": {
        "severity": "medium",
        "summary": "Windows Search export row; useful for indexed path/content review when source-tool provenance is preserved.",
        "evidence_interpretation": "source-tool decoded Windows Search index row",
        "not_proof_of": ["file existence at acquisition time without filesystem corroboration", "deleted-state certainty without source parser validation"],
        "primary_pivots": ["item_path", "file_name", "url", "content_snippet", "modified_at"],
        "correlation_targets": ["MFT", "USN", "Browser history", "Email", "Document metadata"],
        "analyst_questions": [
            "Does the source-tool export identify the same item path/content?",
            "Does MFT/USN prove the file existed or changed near the indexed timestamp?",
            "Should this hit be included in the evidence tray or only used as a search lead?",
        ],
        "risk_tags": ["search-index-hit", "source-tool-export"],
    },
    "windows-search-edb-file": {
        "severity": "medium",
        "summary": "Native Windows.edb inventory; page/string candidates support search triage but not decoded ESE row facts.",
        "evidence_interpretation": "ESE header, page map, and bounded string/page-local candidates",
        "not_proof_of": ["decoded ESE row facts", "authoritative deleted/index state", "native row timestamp"],
        "primary_pivots": ["path_candidate_count", "url_candidate_count", "content_candidate_count", "row_candidate_count", "page_count_scanned"],
        "correlation_targets": ["libesedb/esedbexport", "WinSearchDBAnalyzer", "MFT", "USN", "Browser history"],
        "analyst_questions": [
            "Which page-local candidate should be validated with a dedicated ESE parser?",
            "Do MFT/USN/browser artifacts corroborate the path, URL, or content string?",
            "Are deleted-state markers present only as strings or decoded from the actual row?",
        ],
        "risk_tags": ["native-edb-triage", "row-decoding-required"],
    },
    "windows-search-edb-row-candidate": {
        "severity": "high",
        "summary": "Page-local Windows.edb row candidate; strong search lead but still requires native ESE row validation.",
        "evidence_interpretation": "correlated page-local path, URL, content, and table marker strings",
        "not_proof_of": ["decoded row ownership", "final deleted state", "native row timestamp"],
        "primary_pivots": ["item_path", "file_name", "url", "content_snippet", "page_offset", "deleted_state"],
        "correlation_targets": ["libesedb/esedbexport", "WinSearchDBAnalyzer", "MFT", "USN", "Browser history", "Document viewer"],
        "analyst_questions": [
            "Does a trusted Windows.edb parser decode this exact item?",
            "Does the page offset/hash remain stable in the source image?",
            "What original file/web artifact should be opened to verify the hit?",
        ],
        "risk_tags": ["search-result-review", "page-local-candidate"],
    },
}
WINDOWS_SEARCH_TABLE_MARKERS = {
    "gather-path": ("systemindex_gthrpth", "gthrpth", "scope", "crawl", "file:"),
    "gather-record": ("systemindex_gthr", "workid", "documentid", "docid", "itemurl"),
    "property-store": (
        "systemindex_propertystore",
        "system.itempathdisplay",
        "system.filename",
        "system.size",
        "system.datemodified",
    ),
    "content-index": ("system.search.contents", "contents", "inverted", "phrase"),
    "deleted-state": ("isdeleted", "deleted", "tombstone", "status", "crawlstatus"),
}
