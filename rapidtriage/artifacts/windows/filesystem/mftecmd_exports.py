"""Columns that tell the MFTECmd exports apart, the $SI/$FN times of its $MFT rows and the reasons of its $J rows."""

from __future__ import annotations

from collections.abc import Mapping

from ....core.filetime import event_timestamp_utc_ticks
from ..row_values import first_value
from .mft_attributes import MFT_TIMESTAMP_STOMPING_FIELDS
from .mft_timestamps import mft_timestamp_stomping_analysis
from .usn_records import USN_REASON_FLAGS, reason_flags, rename_hint
from .values import exported_time, whole_number

FAMILY_COLUMNS = {"fromslack": "indx", "updatereasons": "usn", "useczeros": "mft"}
# WHY: Export formats of $LogFile, $Secure:$SDS and $Boot: other structures than an MFT record, a USN record or an index entry.
OTHER_OUTPUT_COLUMNS = ({"redooperation", "undooperation"}, {"ownersid", "groupsid", "saclacecount"}, {"mftclusterblocknumber", "mftentrysize"})
TIME_COLUMNS = dict(zip(MFT_TIMESTAMP_STOMPING_FIELDS, ("created", "lastmodified", "lastrecordchange", "lastaccess")))

# WHY: Export format: UpdateReasonFlag of the USN library that MFTECmd uses names each reason as the Windows constant without its underscores.
REASON_NAMES = {name.replace("_", "").lower(): name for name in (*USN_REASON_FLAGS.values(), "TRANSACTED_CHANGE", "INTEGRITY_CHANGE")}


def mftecmd_family(fields: Mapping[str, object], family: str) -> str:
    """Row family named by the columns of ``fields`` (normalized names), else ``family``."""
    return next((found for column, found in FAMILY_COLUMNS.items() if column in fields), family)


def is_other_mftecmd_output(fields: Mapping[str, object]) -> bool:
    return any(columns <= fields.keys() for columns in OTHER_OUTPUT_COLUMNS)


def mftecmd_time_fields(fields: Mapping[str, object]) -> dict[str, object]:
    """``si_*``/``fn_*`` times and the timestomping comparison of one $MFT row, empty for rows of another tool.

    A row of an alternate stream repeats the times of its host file's row, so it gets none.
    """
    if "useczeros" not in fields or str(first_value(fields, "isads")).lower() == "true":
        return {}
    raw = {kind: {name: first_value(fields, f"{column}0x{kind}") for name, column in TIME_COLUMNS.items()} for kind in ("10", "30")}
    si, fn = ({name: utc_time(value) for name, value in raw[kind].items()} for kind in ("10", "30"))
    same: list[str] = []
    if [name for name, value in raw["30"].items() if value] == ["created_at"] and not raw["10"]["created_at"]:
        # WHY: Export format: without $STANDARD_INFORMATION MFTECmd puts the other three $FILE_NAME times into the 0x10 columns.
        si, fn = {}, {**si, "created_at": fn["created_at"]}
    else:
        # WHY: Export format: MFTECmd leaves a 0x30 timestamp blank when it equals the 0x10 one.
        same = [name for name in TIME_COLUMNS if si[name] and not raw["30"][name]]
        fn.update({name: si[name] for name in same})
    analysis = mft_timestamp_stomping_analysis(attribute_times(si), [{"file_name": first_value(fields, "filename"), **attribute_times(fn)}])
    earlier = str(first_value(fields, "sifn", "timestomped")).lower()
    return {
        "mft_record_reference": f"{first_value(fields, 'entrynumber')}-{first_value(fields, 'sequencenumber')}",
        **{f"si_{name}": text for name, text in si.items() if text},
        **{f"fn_{name}": text for name, text in fn.items() if text},
        **({"fn_times_same_as_si": same} if same else {}),
        **({"si_created_before_fn": earlier == "true"} if earlier in {"true", "false"} else {}),
        "timestamp_stomping_analysis": analysis,
        "time_stomping_suspected": bool(analysis["suspected"]),
        "risk_flags": analysis["risk_flags"],
    }


def utc_time(value: object) -> str:
    """Time text with an explicit zone, ``""`` for a blank or a ``--dt`` format that does not state one."""
    text = exported_time(value)
    return text if event_timestamp_utc_ticks(text)[1] == "iso-offset" else ""


def attribute_times(times: Mapping[str, str]) -> dict[str, object]:
    return {"timestamps": dict(times), "timestamps_filetime": {name: event_timestamp_utc_ticks(text)[0] for name, text in times.items()}}


def mftecmd_reason_fields(fields: Mapping[str, object]) -> dict[str, object]:
    """``reason_flags`` and ``rename_hint`` of one $J row under the names of native USN rows, empty for rows of another tool."""
    text = str(first_value(fields, "updatereasons"))
    if not text:
        return {}
    # WHY: .NET writes the whole value as one number when a bit has no name in the enum; such text is a source record's bit mask.
    number = whole_number(text)
    names = [REASON_NAMES.get(part.strip().lower(), part.strip()) for part in text.split("|")] if number is None else reason_flags(number) or [text]
    return {"reason_flags": names, "rename_hint": rename_hint(names)}
