from __future__ import annotations

import hashlib
import json


def stable_large_case_sha256(payload: object) -> str:
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()


def build_source_search_full_cursor_contract() -> dict[str, object]:
    contract_core = {
        "profile_version": "source-search-full-cursor-scan-contract-v1",
        "qc_prep_item_number": 56,
        "sqlite_row_cap_policy": "no-silent-fixed-row-cap",
        "large_file_byte_window_policy": "bounded-read-with-resume-token",
        "required_diagnostics": [
            "sqlite_scanned_table_count",
            "sqlite_scanned_row_count",
            "sqlite_full_cursor_scan",
            "sqlite_result_limit_reached",
            "sqlite_resume_state",
            "sqlite_truncated_tables",
            "file_scan_start_offset",
            "file_scan_end_offset",
            "file_resume_state",
        ],
        "result_limit_policy": {
            "limit_results_not_rows": True,
            "must_disclose_result_limit": True,
            "must_emit_resume_state_when_limit_reached": True,
            "api_resume_token_round_trip_supported": True,
            "large_file_resume_token_round_trip_supported": True,
        },
        "commercial_claim_allowed": False,
        "commercial_blockers": [
            "source-search-trusted-locator-diff-required",
            "large-sqlite-current-file-search-benchmark-required",
        ],
    }
    return {**contract_core, "contract_hash": stable_large_case_sha256(contract_core)}
