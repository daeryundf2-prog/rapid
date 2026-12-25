"""Windows Search paths, table markers and what each kind of row does not show."""

from __future__ import annotations

PARSER_VERSION = "windows-search-index-import-v9"
PROVIDER_NAME = "windows-search-index"
SEARCH_EDB_PATH = ("ProgramData", "Microsoft", "Search", "Data", "Applications", "Windows", "Windows.edb")
SEARCH_DB_PATH = ("ProgramData", "Microsoft", "Search", "Data", "Applications", "Windows", "Windows.db")
SUPPORTED_EXPORT_SUFFIXES = {".csv", ".json", ".jsonl", ".ndjson"}
EXPORT_HINTS = ("windows.edb", "windows-search", "searchindex", "search-index", "edbexport", "winsearch")
SUSPICIOUS_TERMS = ("powershell", "cmd.exe", "rundll32", "regsvr32", "wmic", "certutil")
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
EDB_SEMANTICS_WARNINGS = {
    "source-tool-export": "Source-tool export fields are accepted as imported rows; validate the exporter version and original Windows.edb hash before report-grade use.",
    "database": "Native Windows.edb inventory proves source database/header/page-string context, not decoded Search row values.",
    "string-pivot": "String pivot is a bounded ESE string hit and must not be treated as a decoded Windows Search row.",
    "page-candidate": "Page candidate groups strings by ESE page offset/hash; row ownership, timestamp, and deleted state remain unverified.",
    "table-candidate": "Table candidate is inferred from marker strings, not from decoded ESE catalog metadata.",
    "row-candidate": "Row candidate is one path, URL or content string; the other strings of its page, native ESE row ownership, timestamp, and deleted state are not decoded.",
}
