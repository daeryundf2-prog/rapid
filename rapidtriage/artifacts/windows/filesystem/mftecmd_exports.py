"""Columns that tell the MFTECmd exports apart."""

from __future__ import annotations

from collections.abc import Mapping

FAMILY_COLUMNS = {"fromslack": "indx", "updatereasons": "usn", "useczeros": "mft"}
# WHY: Export formats of $LogFile, $Secure:$SDS and $Boot: other structures than an MFT record, a USN record or an index entry.
OTHER_OUTPUT_COLUMNS = ({"redooperation", "undooperation"}, {"ownersid", "groupsid", "saclacecount"}, {"mftclusterblocknumber", "mftentrysize"})


def mftecmd_family(fields: Mapping[str, object], family: str) -> str:
    """Row family named by the columns of ``fields`` (normalized names), else ``family``."""
    return next((found for column, found in FAMILY_COLUMNS.items() if column in fields), family)


def is_other_mftecmd_output(fields: Mapping[str, object]) -> bool:
    return any(columns <= fields.keys() for columns in OTHER_OUTPUT_COLUMNS)
