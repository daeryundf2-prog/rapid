"""ESE page, tag, column, and catalog constants."""

from __future__ import annotations

import struct

ESE_MAGIC = 0x89ABCDEF
ESE_CATALOG_PAGE = 4  # pgnoFDPMSO
# WHY: format: the catalog is object 2 of every database (objidFDPMSO).
ESE_CATALOG_OBJID = 2
ESE_PAGE_SIZES = (2048, 4096, 8192, 16384, 32768)
# WHY: format values of the DBFILEHDR dbstate field (esent.h, JET_dbstate*).
ESE_CLEAN_SHUTDOWN = 3
ESE_DATABASE_STATES = {
    1: "just-created",
    2: "dirty-shutdown",
    ESE_CLEAN_SHUTDOWN: "clean-shutdown",
    4: "being-converted",
    5: "force-detach",
}
ESE_MAX_PAGES = 1_000_000
# Long-value (LV) reassembly bounds: a corrupt or crafted LV btree must not loop
# (page next-pointers forming a cycle) or grow past the size its header declares.
ESE_MAX_LONG_VALUE_BYTES = 64 * 1024 * 1024
ESE_MAX_LONG_VALUE_CHUNKS = 65_536
ESE_MAX_BTREE_DEPTH = 16
# Structural corruption inside one record (offsets past its bounds, odd
# multi-value offset arrays, tagged region before the record start). Contained per record:
# the record is reported with RECORD_STRUCTURE_INVALID and its location.
RECORD_DECODE_ERRORS = (IndexError, struct.error, ValueError)
RECORD_STRUCTURE_INVALID = "record-structure-invalid"
# Row marker: a catalog record of the row's table could not be decoded.
TABLE_CATALOG_INCOMPLETE = "table-catalog-incomplete"

# PAGE_FLAG bits
PAGE_FLAG_ROOT = 0x00000001
PAGE_FLAG_LEAF = 0x00000002
PAGE_FLAG_EMPTY = 0x00000008
PAGE_FLAG_SPACE_TREE = 0x00000020
PAGE_FLAG_LONG_VALUE = 0x00000080
PAGE_FLAG_NEW_RECORD_FORMAT = 0x00000800
PAGE_FLAG_NEW_CHECKSUM_FORMAT = 0x00002000
PAGE_CHECKSUM_MISMATCH = "page-checksum-mismatch"

# TAG_FLAG bits
TAG_FLAG_DELETED = 0x02
TAG_FLAG_COMPRESSED = 0x04

# TAGFLD header bits (large pages)
TAGFLD_LONG_VALUE = 0x01
TAGFLD_COMPRESSED = 0x02
TAGFLD_SEPARATED = 0x04
TAGFLD_MULTI_VALUES = 0x08
TAGFLD_TWO_VALUES = 0x10
TAGFLD_NULL = 0x20

# SYSOBJ types
SYSOBJ_TABLE = 1
SYSOBJ_COLUMN = 2
SYSOBJ_INDEX = 3
SYSOBJ_LONG_VALUE = 4
SYSOBJ_CALLBACK = 5

# JET_coltyp -> (name, fixed size)
COLUMN_TYPES = {
    0: ("Nil", 0),
    1: ("Bit", 1),
    2: ("UnsignedByte", 1),
    3: ("Short", 2),
    4: ("Long", 4),
    5: ("Currency", 8),
    6: ("IEEESingle", 4),
    7: ("IEEEDouble", 8),
    8: ("DateTime", 8),
    9: ("Binary", None),
    10: ("Text", None),
    11: ("LongBinary", None),
    12: ("LongText", None),
    13: ("SLV", None),
    14: ("UnsignedLong", 4),
    15: ("LongLong", 8),
    16: ("GUID", 16),
    17: ("UnsignedShort", 2),
}

CODEPAGE_MAP = {1200: "utf-16-le", 1252: "cp1252", 20127: "ascii"}

# Fixed catalog (MSysObjects) column schema: (column_id, name, coltyp[, codepage])
CATALOG_COLUMNS = (
    (1, "ObjidTable", 4),
    (2, "Type", 3),
    (3, "Id", 4),
    (4, "ColtypOrPgnoFDP", 4),
    (5, "SpaceUsage", 4),
    (6, "Flags", 4),
    (7, "PagesOrLocale", 4),
    (8, "RootFlag", 1),
    (9, "RecordOffset", 3),
    (10, "LCMapFlags", 4),
    (11, "KeyMost", 17),
    (12, "LVChunkMax", 4),
    (128, "Name", 10, 1252),
    (129, "Stats", 9),
    (130, "TemplateTable", 10, 1252),
    (131, "DefaultValue", 9),
    (132, "KeyFldIDs", 9),
    (133, "VarSegMac", 9),
    (134, "ConditionalColumns", 9),
    (135, "TupleLimits", 9),
    (136, "Version", 9),
    (137, "SortID", 9),
    (256, "CallbackData", 11),
    (257, "CallbackDependencies", 11),
    (258, "SeparateLV", 11),
    (259, "SpaceHints", 11),
    (260, "SpaceDeferredLVHints", 11),
    (261, "LocaleName", 11),
)
