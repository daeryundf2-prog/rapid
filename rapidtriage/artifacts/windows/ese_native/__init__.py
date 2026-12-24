"""Bounded native ESE (Extensible Storage Engine) database decoding.

Implements the minimal ESE pipeline needed to decode table rows without
a full JET engine:

- DBFILEHDR page-size detection (signature already probed by ese.py)
- PGHDR/PGHDR2 page headers and the tag array at the end of each page
- B-tree branch/leaf node parsing (key prefix + suffix compression)
- MSysObjects catalog bootstrap with the fixed catalog column schema
- RECHDR record decode: fixed columns with null bitmap, variable
  columns with the offset array, tagged columns via the TAGFLD array

Deliberately not implemented (emitted as explicit limitations):

- ESE transaction-log replay (dirty databases miss tail writes)
- XPRESS9/XPRESS10/LZ4 column compression (value withheld, marked per field)
- Repair of a page with its error-correcting code (a page whose checksum
  does not hold is reported, and read as it is)

The format layout follows the public Extensible-Storage-Engine sources
and is cross-checked against dissect.esedb in
scripts/srum-reference-diff.py.
"""

from __future__ import annotations

from .constants import (
    PAGE_CHECKSUM_MISMATCH,
    RECORD_STRUCTURE_INVALID,
    TABLE_CATALOG_INCOMPLETE,
)
from .database import EseDatabase, decode_ese_database
from .pages import EseNode
from .records import EseRecordData
from .tables import EseTable
from .values import decompress_ese_value

__all__ = [
    "PAGE_CHECKSUM_MISMATCH",
    "RECORD_STRUCTURE_INVALID",
    "TABLE_CATALOG_INCOMPLETE",
    "EseDatabase",
    "EseNode",
    "EseRecordData",
    "EseTable",
    "decode_ese_database",
    "decompress_ese_value",
]
