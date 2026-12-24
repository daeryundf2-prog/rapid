"""Rows of the property table of ``Windows.edb``: one per indexed file, visited page, message or note.

Windows 7 keeps them in ``SystemIndex_0A``, Windows 8 and later in ``SystemIndex_PropertyStore``, whose column names
carry a number before the property name (``4447-System_ItemPathDisplay``). A FILETIME column is eight raw bytes, in
Windows 7 the most significant first. The reader does not replay the transaction log of a database that was not shut
down cleanly, and items deleted from the index are not searched for.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import filetime_to_iso
from ..ese_native import RECORD_STRUCTURE_INVALID, EseDatabase
from ..xpress_huffman import XpressHuffmanError, decompress
from .exports import build_search_index_entry

PROPERTY_TABLES = ("SystemIndex_PropertyStore", "SystemIndex_0A")
MAX_EDB_BYTES = 512 * 1024 * 1024
MAX_EDB_ROWS = 200_000
MAX_VALUE_TEXT = 4000
COLUMN_NUMBER = re.compile(r"^\d+[A-Z]?-")
# WHY: the value decides its byte order: read the wrong way round, no time between these years stays between them.
FILETIME_1980, FILETIME_2100 = 119_600_064_000_000_000, 157_469_184_000_000_000
# Properties that say what was indexed, from where and when; some hundred others describe media and layout.
KEPT_PROPERTIES = frozenset(
    ["DocID", "WorkID", "System_ItemPathDisplay", "System_ItemUrl", "System_ItemNameDisplay", "System_FileName", "System_Title", "System_Subject", "System_Author", "System_Kind", "System_MIMEType", "System_Size", "System_FileOwner", "System_Search_Store", "System_Search_AutoSummary", "System_Search_GatherTime", "System_DateCreated", "System_DateModified", "System_DateAccessed", "System_Link_TargetUrl", "Microsoft_IE_TargetUrl", "System_Message_FromName", "System_Message_FromAddress", "System_Message_ToName", "System_Message_ToAddress", "System_Message_DateSent", "System_Message_DateReceived", "System_Message_AttachmentNames", "System_ActivityHistory_StartTime", "System_ActivityHistory_EndTime", "System_ActivityHistory_AppId"]
)


def edb_time(raw: bytes) -> str:
    """The UTC time of an eight byte FILETIME column in either byte order; empty when neither gives a plausible year."""
    readings = (int.from_bytes(raw, "big"), int.from_bytes(raw, "little")) if len(raw) == 8 else ()
    return next((filetime_to_iso(value) for value in readings if FILETIME_1980 <= value < FILETIME_2100), "")


def summary_text(raw: bytes) -> str:
    """The text of a Windows 7 ``System_Search_AutoSummary``; empty when it is not in the known encoding.

    Format (libesedb, ``windows_search.c``): every byte is masked with its position and the size of the value. The first
    byte then says whether the rest is LZXPRESS Huffman data after a 16 bit size (2), and whether the text has one byte
    per character (1) or runs of a count, the upper byte the run shares, and the lower bytes.
    """
    mask = (0x05000113 ^ len(raw)).to_bytes(4, "little")
    data = bytes(byte ^ mask[index & 3] ^ (index & 0xFF) for index, byte in enumerate(raw))
    if not data or data[0] > 3:
        return ""
    kind, text = data[0], data[1:]
    if kind & 2:
        try:
            text = decompress(text[2:], int.from_bytes(text[:2], "little"))
        except XpressHuffmanError:
            return ""
    if kind & 1:
        return text.decode("latin-1")
    units = bytearray()
    position = 0
    while position + 2 <= len(text):
        count, upper = text[position], text[position + 1]
        for lower in text[position + 2 : position + 2 + count]:
            units += bytes((lower, upper))
        position += 2 + count
    return units.decode("utf-16-le", "replace")


def property_value(name: str, value: object) -> object:
    if isinstance(value, (list, tuple)):
        return [property_value(name, item) for item in value]
    if isinstance(value, (bytes, bytearray)):
        if name.endswith("_Size"):
            # WHY: the same two byte orders: a size read the wrong way round is at least 2**32 times too large.
            return min(int.from_bytes(value, "big"), int.from_bytes(value, "little"))
        if name == "System_Search_AutoSummary":
            return summary_text(bytes(value))[:MAX_VALUE_TEXT]
        return edb_time(bytes(value)) if "Date" in name or name.endswith("Time") else bytes(value).hex()[:MAX_VALUE_TEXT]
    return value.rstrip("\x00")[:MAX_VALUE_TEXT] if isinstance(value, str) else value


def collect_edb_rows(path: Path, source_hashes: Mapping[str, str]) -> tuple[list[ArtifactRecord], str]:
    """The decoded rows of ``path``, and in Korean why they are none or not all (empty when complete)."""
    try:
        if path.stat().st_size > MAX_EDB_BYTES:
            return [], f"파일이 {MAX_EDB_BYTES // 1024**2:,} MB를 넘음"
        database = EseDatabase(path.read_bytes())
    except Exception as exc:  # a damaged database must not stop the collector
        return [], f"데이터베이스를 열지 못함({type(exc).__name__})"
    table = next((item for name in PROPERTY_TABLES for item in database.tables if item.name == name), None)
    if table is None:
        return [], "색인 표(SystemIndex_PropertyStore, SystemIndex_0A)를 찾지 못함"
    records: list[ArtifactRecord] = []
    damaged = 0
    try:
        for node, row, markers in database.iter_table_rows(table):
            if any(marker.startswith(RECORD_STRUCTURE_INVALID) for marker in markers):
                damaged += 1
                continue
            if len(records) >= MAX_EDB_ROWS:
                return records, f"앞의 {MAX_EDB_ROWS:,}행만 읽음"
            named = {COLUMN_NUMBER.sub("", str(name)): value for name, value in row.items() if value is not None}
            values = {name: property_value(name, value) for name, value in named.items() if name in KEPT_PROPERTIES}
            record = build_search_index_entry(path, values, len(records), source_hashes, "")
            record.details.update(
                parser="windows-search-edb-rows",
                coverage_status="native-row-decoded",
                source_table=table.name,
                source_offset=node.record_file_offset,
            )
            records.append(record)
    except Exception as exc:
        return records, f"표를 끝까지 읽지 못함({type(exc).__name__})"
    return records, f"손상된 {damaged:,}행을 읽지 못함" if damaged else ""
