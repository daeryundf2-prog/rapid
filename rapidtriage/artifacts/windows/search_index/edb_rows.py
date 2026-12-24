"""Rows of the property table of ``Windows.edb``: one per indexed file, visited page, message or note.

Windows 7 keeps them in ``SystemIndex_0A``, Windows 8 and later in ``SystemIndex_PropertyStore``, whose column names
carry a number before the property name (``4447-System_ItemPathDisplay``). The reader does not replay the transaction log of a database that was not shut
down cleanly, and items deleted from the index are not searched for.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Literal

from ....core.models import ArtifactRecord
from ..._shared import filetime_to_iso
from ..ese_native import PAGE_CHECKSUM_MISMATCH, RECORD_STRUCTURE_INVALID, EseDatabase
from ..xpress_huffman import XpressHuffmanError, decompress
from .exports import build_search_index_entry

# WHY: evidence format: byte order of the FILETIME and size columns, which are raw bytes, by the table: Windows 7 and Windows 8 or later.
PROPERTY_TABLES: dict[str, Literal["little", "big"]] = {"SystemIndex_PropertyStore": "little", "SystemIndex_0A": "big"}
MAX_EDB_BYTES = 512 * 1024 * 1024
MAX_EDB_ROWS = 200_000
MAX_VALUE_TEXT = 4000
COLUMN_NUMBER = re.compile(r"^\d+[A-Z]?-")
FILETIME_1980, FILETIME_2100 = 119_600_064_000_000_000, 157_469_184_000_000_000
KEPT_PROPERTIES = frozenset(
    (
        "DocID", "WorkID", "System_ItemPathDisplay", "System_ItemUrl", "System_ItemNameDisplay", "System_FileName",
        "System_Title", "System_Subject", "System_Author", "System_Kind", "System_MIMEType", "System_Size", "System_FileOwner",
        "System_Search_Store", "System_Search_AutoSummary", "System_Search_GatherTime", "System_DateCreated",
        "System_DateModified", "System_DateAccessed", "System_Link_TargetUrl", "Microsoft_IE_TargetUrl",
        "System_Message_FromName", "System_Message_FromAddress", "System_Message_ToName", "System_Message_ToAddress",
        "System_Message_DateSent", "System_Message_DateReceived", "System_Message_AttachmentNames",
        "System_ActivityHistory_StartTime", "System_ActivityHistory_EndTime", "System_ActivityHistory_AppId",
    )
)


def edb_time(raw: bytes, order: Literal["little", "big"]) -> tuple[str, bool]:
    """The UTC time of an eight byte FILETIME column, and whether its raw bytes must stay visible.

    WHY: about one time in 500 is also a plausible time when its bytes are read the other way round, and one that is
    plausible only that way contradicts the order of the table: the reader has to see the bytes in both cases."""
    if len(raw) != 8 or not any(raw):
        return "", False
    value, reverse = int.from_bytes(raw, order), int.from_bytes(raw[::-1], order)
    plausible, doubtful = (FILETIME_1980 <= item < FILETIME_2100 for item in (value, reverse))
    return filetime_to_iso(value) if plausible else "", doubtful or not plausible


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


def property_value(name: str, value: object, order: Literal["little", "big"], raw_times: dict[str, str]) -> object:
    if isinstance(value, (list, tuple)):
        return [property_value(name, item, order, raw_times) for item in value]
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if name.endswith("_Size"):
            return int.from_bytes(raw, order)
        if name == "System_Search_AutoSummary":
            return summary_text(raw)[:MAX_VALUE_TEXT]
        if "Date" in name or name.endswith("Time"):
            text, keep_raw = edb_time(raw, order)
            if keep_raw:
                raw_times[name] = raw.hex()
            return text
        return raw.hex()[:MAX_VALUE_TEXT]
    return value.rstrip("\x00")[:MAX_VALUE_TEXT] if isinstance(value, str) else value


def _database_gaps(database: EseDatabase) -> Iterator[str]:
    """What is known to be missing from a walked database, in Korean."""
    if pages := len({number for number, _reason in database.page_failures} - database.damaged_pages):
        yield f"페이지 {pages:,}개를 읽지 못함(잘렸거나 손상된 파일)"
    if database.damaged_pages:
        yield (
            f"페이지 {len(database.damaged_pages):,}개의 체크섬이 맞지 않음. 그 페이지의 행은 빠졌거나 값이 틀릴 수 있음"
            f"(읽은 행에는 page_checksum={PAGE_CHECKSUM_MISMATCH})"
        )
    if database.limitations:
        yield "정상 종료되지 않은 데이터베이스(dirty)라 트랜잭션 로그에만 있는 최근 행이 빠졌을 수 있음"


def iter_edb_rows(path: Path, source_hashes: Mapping[str, str], gaps: list[str]) -> Iterator[ArtifactRecord]:
    """The decoded rows of ``path``. ``gaps`` gets in Korean why they are none or may not be all."""
    try:
        if path.stat().st_size > MAX_EDB_BYTES:
            gaps.append(f"파일이 {MAX_EDB_BYTES // 1024**2:,} MB를 넘음")
            return
        database = EseDatabase(path.read_bytes())
    except Exception as exc:
        gaps.append(f"데이터베이스를 열지 못함({type(exc).__name__})")
        return
    table = next((item for name in PROPERTY_TABLES for item in database.tables if item.name == name), None)
    if table is None:
        gaps.extend(("색인 표(SystemIndex_PropertyStore, SystemIndex_0A)를 찾지 못함", *_database_gaps(database)))
        return
    order = PROPERTY_TABLES[table.name]
    count = damaged = unread_values = 0
    try:
        for node, row, markers in database.iter_table_rows(table):
            if any(marker.startswith(RECORD_STRUCTURE_INVALID) for marker in markers):
                damaged += 1
                continue
            if count >= MAX_EDB_ROWS:
                gaps.append(f"앞의 {MAX_EDB_ROWS:,}행만 읽음")
                break
            named = {COLUMN_NUMBER.sub("", str(name)): value for name, value in row.items() if value is not None}
            raw_times: dict[str, str] = {}
            values = {name: property_value(name, value, order, raw_times) for name, value in named.items() if name in KEPT_PROPERTIES}
            unread = sorted(KEPT_PROPERTIES.intersection(COLUMN_NUMBER.sub("", str(name)) for name in row.unreadable_values))
            unread_values += len(unread)
            record = build_search_index_entry(path, values, count, source_hashes, "")
            record.details.update(
                parser="windows-search-edb-rows",
                coverage_status="native-row-decoded",
                source_table=table.name,
                source_offset=node.record_file_offset,
                **({"page_checksum": PAGE_CHECKSUM_MISMATCH} if PAGE_CHECKSUM_MISMATCH in markers else {}),
                **({"raw_times": raw_times} if raw_times else {}),
                **({"unreadable_properties": unread} if unread else {}),
            )
            count += 1
            yield record
    except Exception as exc:
        gaps.append(f"표를 끝까지 읽지 못함({type(exc).__name__})")
    if damaged:
        gaps.append(f"손상된 {damaged:,}행을 읽지 못함")
    if table.catalog_incomplete:
        gaps.append("열 목록이 온전하지 않아 일부 값을 읽지 못함")
    if unread_values:
        gaps.append(f"값 {unread_values:,}개를 읽지 못함(행의 unreadable_properties)")
    gaps.extend(_database_gaps(database))
