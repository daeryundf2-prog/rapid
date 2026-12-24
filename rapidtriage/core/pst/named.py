"""Named properties: the ids a mailbox or .msg file gives to properties known by set and number ([MS-PST] 2.4.7)."""

from __future__ import annotations

import struct
import uuid

from .errors import NAMED_PROPERTIES, PstError
from .ltp import PropertyContext
from .ndb import NodeDatabase

NAME_MAP_NID = 0x61
GUID_STREAM, ENTRY_STREAM = 0x0002, 0x0003
_FIRST_NAMED_ID = 0x8000

PSETID_APPOINTMENT = uuid.UUID("00062002-0000-0000-c000-000000000046")
PSETID_TASK = uuid.UUID("00062003-0000-0000-c000-000000000046")
PSETID_ADDRESS = uuid.UUID("00062004-0000-0000-c000-000000000046")
PSETID_COMMON = uuid.UUID("00062008-0000-0000-c000-000000000046")
PSETID_MEETING = uuid.UUID("6ed8da90-450b-101b-98da-00aa003f1305")
_KNOWN_SETS = frozenset({PSETID_APPOINTMENT, PSETID_TASK, PSETID_ADDRESS, PSETID_COMMON, PSETID_MEETING})


def read_named_properties(ndb: NodeDatabase) -> dict[tuple[uuid.UUID, int], int]:
    """``(property set, number) -> property id`` for the calendar, contact and task sets."""
    try:
        node = ndb.node(NAME_MAP_NID)
        if node is None:
            raise PstError("이름 목록 노드가 없음")
        context = PropertyContext(ndb, node, "이름 목록")
        guids, entries = context.find(GUID_STREAM), context.find(ENTRY_STREAM)
    except PstError as exc:
        ndb.problems.note(NAMED_PROPERTIES, f"{exc}")
        return {}
    return parse_name_map(guids[1] if guids else b"", entries[1] if entries else b"")


def parse_name_map(guid_data: bytes, entries: bytes) -> dict[tuple[uuid.UUID, int], int]:
    """The map of :func:`read_named_properties` from its GUID and entry streams."""
    names: dict[tuple[uuid.UUID, int], int] = {}
    for number, guid_field, index in struct.iter_unpack("<IHH", entries[: len(entries) // 8 * 8]):
        # WHY: entry format: bit 0 marks a string name; set indexes 1 and 2 are PS_MAPI and PS_PUBLIC_STRINGS ([MS-PST] 2.4.7.1).
        position = ((guid_field >> 1) - 3) * 16
        if guid_field & 1 or position < 0 or position + 16 > len(guid_data):
            continue
        guid = uuid.UUID(bytes_le=guid_data[position : position + 16])
        if guid in _KNOWN_SETS:
            names[guid, number] = _FIRST_NAMED_ID + index
    return names
