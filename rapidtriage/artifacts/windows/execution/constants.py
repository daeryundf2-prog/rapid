"""Execution artifact constants: versions, limits, review catalog, diff fields."""

from __future__ import annotations

PARSER_VERSION = "windows-execution-v15"
PROVIDER_NAME = "windows-execution"
STRING_CANDIDATE_LIMIT = 100
REGISTRY_EXPORT_EXT = ".reg"
SRUM_IMPORT_SUFFIXES = {".csv", ".json", ".jsonl", ".ndjson"}
AMCACHE_HIVE_NAME = "AMCACHE.HVE"
SYSTEM_HIVE_NAME = "SYSTEM"
MAX_NATIVE_AMCACHE_SCAN_BYTES = 64 * 1024 * 1024
MAX_NATIVE_SRUM_SCHEMA_ROWS = 1_000_000
AMCACHE_INVENTORY_SECTIONS = ("InventoryApplicationFile", "File", "InventoryApplication", "Programs")
# Further Amcache inventories (Windows 10+), emitted as their own row types. Value = (artifact_type, Korean label).
AMCACHE_EXTENDED_SECTIONS: dict[str, tuple[str, str]] = {
    "InventoryDriverBinary": ("amcache-driver-binary", "Amcache 드라이버 바이너리"),
    "InventoryDriverPackage": ("amcache-driver-package", "Amcache 드라이버 패키지"),
    "InventoryDevicePnp": ("amcache-device-pnp", "Amcache PnP 장치"),
    "InventoryDeviceContainer": ("amcache-device-container", "Amcache 장치 컨테이너"),
    "InventoryApplicationShortcut": ("amcache-application-shortcut", "Amcache 응용 프로그램 바로 가기"),
    "DeviceCensus": ("amcache-device-census", "Amcache DeviceCensus 시스템 정보"),
}
# Values that are license secrets: shown masked (last group only).
AMCACHE_MASKED_VALUE_NAMES = {"oa3xoriginalproductkey"}
AMCACHE_ROW_CLUSTER_WINDOW_BYTES = 4096
MAX_NATIVE_SHIMCACHE_SCAN_BYTES = 64 * 1024 * 1024
SHIMCACHE_ROW_CLUSTER_WINDOW_BYTES = 4096
SHIMCACHE_WIN8_STATS_SIZE = 0x80
SHIMCACHE_WIN10_STATS_SIZE = 0x30
SHIMCACHE_ENTRY_META_LEN = 12
SHIMCACHE_MAX_ENTRIES = 8192
NTUSER_HIVE_NAME = "NTUSER.DAT"
USERASSIST_XP_COUNTER_NOTE = (
    "16바이트 레코드의 실행 횟수는 5에서 시작합니다. 실제 실행 횟수는 원래 값(run_counter)에서 5를 뺀 값으로 보십시오."
)
USERASSIST_GUID_PATH_MAPPINGS = {
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": r"%SYSTEM32%",
    "{6D809377-6AF0-444B-8957-A3773F02200E}": r"%PROGRAMFILES%",
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": r"%PROGRAMFILES(X86)%",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": r"%WINDIR%",
    "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs",
    "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": r"%AppData%\Microsoft\Internet Explorer\Quick Launch\User Pinned",
    "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": r"%AppData%\Microsoft\Windows\Start Menu\Programs",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": r"%WINDIR%\SysWOW64",
}
USERASSIST_METADATA_NAMES = {"UEME_CTLSESSION", "UEME_CTLCUACOUNT:CTOR"}
MAX_NATIVE_BAM_DAM_SCAN_BYTES = 64 * 1024 * 1024
BAM_DAM_ROW_CLUSTER_WINDOW_BYTES = 4096
POWERSHELL_HISTORY = ("AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt")

EXECUTION_KEYWORDS = {
    "amcache": ("Amcache", "InventoryApplicationFile", "InventoryApplication", "Root\\File"),
    "shimcache": ("AppCompatCache", "AppCompatFlags\\Compatibility Assistant\\Store"),
    "userassist": ("UserAssist",),
    "bam": ("Services\\bam\\State\\UserSettings", "Services\\dam\\State\\UserSettings"),
}
SUSPICIOUS_COMMAND_TERMS = (
    "powershell -enc",
    "frombase64string",
    "invoke-expression",
    "downloadstring",
    "rundll32",
    "regsvr32",
    "wmic",
    "certutil",
    "bitsadmin",
    "schtasks",
    "vssadmin delete shadows",
)
EXECUTION_NATIVE_CAPABILITIES = {
    "amcache_export_mapping": True,
    "amcache_native_string_pivots": True,
    "shimcache_export_mapping": True,
    "shimcache_native_string_pivots": True,
    "bam_export_mapping": True,
    "bam_native_string_pivots": True,
    "srum_export_mapping": True,
    "srum_ese_header_probe": True,
    "srum_native_string_pivots": True,
    "srum_table_marker_candidates": True,
    "srum_row_string_candidates": True,
    "native_amcache_schema_decode": True,
    "native_shimcache_binary_decode": True,
    "native_bam_system_hive_decode": True,
    "native_userassist_value_decode": True,
    "native_ese_catalog_decode": True,
    "native_srum_page_row_decode": True,
}
EXECUTION_REPORT_GRADE_BLOCKERS = [
    "execution-artifact-trusted-diff-required",
    "native-amcache-schema-decoding-required",
    "native-appcompatcache-layout-decoding-required",
    "native-system-hive-bam-decoding-required",
    "native-ese-catalog-decoding-required",
    "native-ese-page-row-decoding-required",
    "known-answer-execution-artifact-validation-required",
]
EXECUTION_TRUSTED_TOOL_HINTS = ("amcacheparser", "appcompatcacheparser", "shimcacheparser", "srumecmd", "recmd", "velociraptor")
EXECUTION_DIFF_COMPARE_FIELDS = (
    "executable_path",
    "device_path",
    "timestamp",
    "timestamp_source",
    "sha1",
    "user_sid",
    "user",
    "table_family",
    "url",
    "network_profile",
    "interface_luid",
    "bytes_sent",
    "bytes_received",
    "energy_usage",
    "cpu_time",
    "program_name",
    "publisher",
    "file_description",
    "product_name",
    "source_format",
    "source_key",
    "source_offset",
    "cache_order",
    "os_build",
    "counter_sha256",
    "semantics_warning",
)
EXECUTION_DIFF_REQUIRED_FIELDS_BY_FAMILY = {
    "amcache": ("executable_path", "sha1", "semantics_warning"),
    "shimcache-appcompatcache": ("executable_path", "cache_order", "semantics_warning"),
    "bam-dam": ("executable_path", "user_sid", "timestamp", "source_key", "source_offset", "semantics_warning"),
    "srum": ("executable_path", "timestamp", "table_family", "source_format", "semantics_warning"),
}
QC_PREP_EXECUTION_ITEM_NUMBERS = {
    "amcache-entry": 22,
    "amcache-hive": 22,
    "shimcache-entry": 23,
    "bam-entry": 24,
    "srum-network-usage": 25,
    "srum-app-resource-usage": 25,
    "srum-database-file": 25,
    "srum-database-pivot": 25,
    "srum-table-candidate": 25,
    "srum-row-candidate": 25,
}
EXECUTION_ANALYST_REVIEW_CATALOG = {
    "amcache-entry": {
        "severity": "medium",
        "summary": "Amcache program inventory/execution-related pivot; useful for path/hash/install context but not standalone execution proof.",
        "evidence_interpretation": "program presence, install, and execution-related metadata depending on schema/version",
        "not_proof_of": ["standalone execution", "precise last-run time without schema validation"],
        "primary_pivots": ["executable_path", "sha1", "sha1_candidates", "program_name", "publisher", "timestamp"],
        "correlation_targets": ["Prefetch", "BAM/DAM", "SRUM", "ShimCache", "MFT/USN", "EventLog 4688/Sysmon 1"],
        "analyst_questions": [
            "Does a trusted Amcache parser confirm the same row and schema version?",
            "Do Prefetch/BAM/SRUM/EventLog/MFT corroborate actual execution?",
            "Is the path/hash suspicious or located in a user-writable directory?",
        ],
        "risk_tags": ["program-inventory", "execution-related-pivot"],
    },
    "amcache-hive": {
        "severity": "medium",
        "summary": "Native Amcache.hve inventory; bounded string pivots expose candidate paths/hashes until schema decoding is validated.",
        "evidence_interpretation": "candidate Amcache paths and hashes from bounded native hive scan",
        "not_proof_of": ["decoded row semantics", "execution timestamp"],
        "primary_pivots": ["path_candidates", "sha1_candidates", "amcache_candidate_cluster_count"],
        "correlation_targets": ["AmcacheParser", "RECmd", "Prefetch", "BAM/DAM", "SRUM", "MFT/USN"],
        "analyst_questions": [
            "Which candidate path/hash needs row-level Amcache validation?",
            "Does a trusted parser decode the same inventory row?",
            "Are suspicious paths corroborated by filesystem and execution artifacts?",
        ],
        "risk_tags": ["native-string-pivot", "schema-validation-required"],
    },
    "shimcache-entry": {
        "severity": "medium",
        "summary": "ShimCache/AppCompatCache presence/order pivot; never treat it as standalone proof of execution.",
        "evidence_interpretation": "program presence/cache order with OS-build-dependent timestamp semantics",
        "not_proof_of": ["program execution", "exact run time"],
        "primary_pivots": ["executable_path", "cache_order", "timestamp", "source_offset"],
        "correlation_targets": ["Amcache", "Prefetch", "BAM/DAM", "MFT/USN", "EventLog 4688/Sysmon 1"],
        "analyst_questions": [
            "What OS build/layout applies to this AppCompatCache record?",
            "Does another execution artifact corroborate the executable actually ran?",
            "Is the cache order/path suspicious or user-writable?",
        ],
        "risk_tags": ["presence-pivot", "not-execution-proof"],
    },
    "bam-entry": {
        "severity": "high",
        "summary": "BAM/DAM recent-execution pivot; strong when SID, device path, and FILETIME are validated.",
        "evidence_interpretation": "recent execution indicator candidate tied to user SID and device path",
        "not_proof_of": ["complete execution timeline without correlation", "decoded binary FILETIME unless validated"],
        "primary_pivots": ["executable_path", "device_path", "user_sid", "timestamp", "source_key"],
        "correlation_targets": ["Prefetch", "SRUM", "UserAssist", "EventLog 4688/Sysmon 1", "MFT/USN"],
        "analyst_questions": [
            "Does the SID map to the expected account?",
            "Can Prefetch/SRUM/UserAssist/EventLog corroborate execution?",
            "Was the device path normalized to a filesystem path?",
        ],
        "risk_tags": ["recent-execution-pivot", "correlation-required"],
    },
    "srum-network-usage": {
        "severity": "medium",
        "summary": "SRUM network/resource usage export; pivot by application, user, timestamp, counters, and network profile.",
        "evidence_interpretation": "application resource/network usage from source-tool export",
        "not_proof_of": ["full process lineage", "payload content"],
        "primary_pivots": ["app_id", "user", "timestamp", "bytes_total", "network_profile"],
        "correlation_targets": ["Process execution", "DNS", "Browser history", "Firewall", "MFT/USN", "SRUDB.dat"],
        "analyst_questions": [
            "Which application generated network/resource counters?",
            "Do process, DNS, browser, or firewall artifacts explain the network usage?",
            "Does source-tool provenance confirm table and timestamp semantics?",
        ],
        "risk_tags": ["resource-usage", "network-usage"],
    },
    "srum-database-file": {
        "severity": "medium",
        "summary": "Native SRUDB.dat inventory; ESE header/string pivots need dedicated SRUM row decoding for report-grade usage.",
        "evidence_interpretation": "SRUM database presence plus table/string/row candidates",
        "not_proof_of": ["decoded SRUM row facts", "validated counters or timestamps"],
        "primary_pivots": ["native_srum_table_candidate_count", "native_srum_row_candidate_count", "path_candidates", "url_candidates"],
        "correlation_targets": ["SrumECmd", "libesedb", "Process execution", "Network artifacts", "MFT/USN"],
        "analyst_questions": [
            "Does a dedicated SRUM parser decode the same rows?",
            "Which candidate app/URL/table should be validated first?",
            "Are database page size and file alignment plausible?",
        ],
        "risk_tags": ["ese-database", "native-row-validation-required"],
    },
    "srum-database-pivot": {
        "severity": "info",
        "summary": "SRUDB native string pivot; useful for search/correlation but not decoded row semantics.",
        "evidence_interpretation": "app/path/URL string presence inside SRUDB.dat",
        "not_proof_of": ["usage timestamp", "counter value", "row ownership"],
        "primary_pivots": ["candidate_kind", "candidate_value", "app_id", "url"],
        "correlation_targets": ["SrumECmd", "Browser history", "DNS", "MFT/USN", "EventLog"],
        "analyst_questions": [
            "Which decoded SRUM row contains this string?",
            "Does the app/URL appear in browser, DNS, or filesystem artifacts?",
            "Is the string only a schema/resource marker or actual usage data?",
        ],
        "risk_tags": ["string-pivot", "validation-required"],
    },
    "srum-table-candidate": {
        "severity": "info",
        "summary": "SRUDB table-family candidate from native markers; validate catalog and row decoding before reporting.",
        "evidence_interpretation": "bounded native marker cluster that suggests a SRUM table family",
        "not_proof_of": ["decoded table catalog", "decoded row facts"],
        "primary_pivots": ["table_family", "matched_marker_count", "source_offset"],
        "correlation_targets": ["SrumECmd", "libesedb", "SRUDB.dat row candidates"],
        "analyst_questions": [
            "Does a dedicated ESE/SRUM parser confirm this table family?",
            "Do decoded rows exist for this marker cluster?",
            "Are marker offsets plausible within ESE page boundaries?",
        ],
        "risk_tags": ["table-candidate", "validation-required"],
    },
    "srum-row-candidate": {
        "severity": "medium",
        "summary": "SRUM row candidate clustered from nearby strings; validate ESE row decoding before reporting facts.",
        "evidence_interpretation": "bounded native string cluster that resembles a SRUM usage row",
        "not_proof_of": ["decoded row fact", "final counter/timestamp semantics"],
        "primary_pivots": ["app_id", "timestamp", "table_family", "bytes_received", "bytes_sent", "source_offset"],
        "correlation_targets": ["SrumECmd", "libesedb", "Process execution", "Network artifacts", "MFT/USN"],
        "analyst_questions": [
            "Can a trusted SRUM parser confirm table, row, counters, and timestamp?",
            "Do process/network artifacts corroborate the app and usage window?",
            "Is this cluster a false positive from nearby strings?",
        ],
        "risk_tags": ["row-candidate", "validation-required"],
    },
}
