"""Triage decoding of SAM F and V values found in .reg exports."""

from __future__ import annotations

from ..registry import filetime_to_iso_ticks
from .constants import SAM_V_DATA_BASE_OFFSET, SAM_V_STRING_LAYOUT
from .values import (
    extract_utf16le_strings,
    parse_reg_binary,
    user_account_control_flags,
)


def decode_sam_binary_field(field_name: str, value: str) -> dict[str, object]:
    raw = parse_reg_binary(value)
    decoded: dict[str, object] = {
        "present": True,
        "byte_count": len(raw),
        "decoded": False,
        "decoder_scope": "sam-fv-triage-candidate",
        "validation_note": "SAM F/V binary field is partially decoded for triage only; validate offsets against OS version and a second parser before testimony.",
    }
    if field_name == "F":
        f_decoded = decode_sam_f_value(raw)
        decoded.update(f_decoded)
        decoded["decoded"] = bool(f_decoded)
    elif field_name == "V":
        v_decoded = decode_sam_v_value(raw)
        decoded.update(v_decoded)
        decoded["decoded"] = bool(v_decoded.get("string_candidates") or v_decoded.get("layout_string_fields"))
    return decoded


def decode_sam_f_value(raw: bytes) -> dict[str, object]:
    if len(raw) < 16:
        return {}
    timestamp_offsets = {
        "last_logon_at": 0x08,
        "password_last_set_at": 0x18,
        "account_expires_at": 0x20,
        "last_failed_logon_at": 0x28,
    }
    decoded_timestamps: dict[str, str] = {}
    for name, offset in timestamp_offsets.items():
        if offset + 8 > len(raw):
            continue
        parsed = filetime_to_iso_ticks(int.from_bytes(raw[offset : offset + 8], "little", signed=False))
        if parsed:
            decoded_timestamps[name] = parsed
    result: dict[str, object] = {}
    if decoded_timestamps:
        result["decoded_timestamps"] = decoded_timestamps
    if len(raw) >= 0x34:
        rid = int.from_bytes(raw[0x30:0x34], "little", signed=False)
        if 0 < rid < 0x10000000:
            result["rid_decimal_candidate"] = rid
            result["rid_hex_candidate"] = f"{rid:08X}"
    if len(raw) >= 0x38:
        primary_group = int.from_bytes(raw[0x34:0x38], "little", signed=False)
        if 0 < primary_group < 0x10000000:
            result["primary_group_rid_candidate"] = primary_group
    if len(raw) >= 0x3C:
        uac = int.from_bytes(raw[0x38:0x3C], "little", signed=False)
        if uac:
            result["user_account_control_candidate"] = uac
            result["user_account_control_flags"] = user_account_control_flags(uac)
    if len(raw) >= 0x44:
        result["country_code_candidate"] = int.from_bytes(raw[0x3C:0x3E], "little", signed=False)
        result["bad_password_count_candidate"] = int.from_bytes(raw[0x40:0x42], "little", signed=False)
        result["logon_count_candidate"] = int.from_bytes(raw[0x42:0x44], "little", signed=False)
    return result


def decode_sam_v_value(raw: bytes) -> dict[str, object]:
    """Extract conservative SAM V string metadata without claiming OS-version-complete decoding."""

    strings = extract_utf16le_strings(raw, min_chars=3, limit=20)
    result: dict[str, object] = {
        "string_candidates": strings,
        "layout_profile": "sam-v-offset-length-candidate-v1",
        "layout_base_offset": SAM_V_DATA_BASE_OFFSET,
        "layout_validation_status": "fallback-string-scan",
        "layout_string_fields": {},
        "layout_field_candidates": [],
    }
    if len(raw) < SAM_V_DATA_BASE_OFFSET:
        return result

    field_values: dict[str, str] = {}
    field_candidates: list[dict[str, object]] = []
    for field_name, descriptor_offset in SAM_V_STRING_LAYOUT:
        candidate = decode_sam_v_string_descriptor(raw, field_name, descriptor_offset)
        if not candidate:
            continue
        field_candidates.append(candidate)
        if candidate.get("decoded_text"):
            field_values[field_name] = str(candidate["decoded_text"])

    if field_candidates:
        result["layout_field_candidates"] = field_candidates
        result["layout_string_fields"] = field_values
        result["layout_validation_status"] = (
            "layout-string-candidates-present" if field_values else "layout-descriptors-present-no-text"
        )
        result["reportability_warning"] = (
            "SAM V offsets are treated as OS-version-sensitive candidates; validate field semantics "
            "with a trusted SAM parser before final account testimony."
        )
    return result


def decode_sam_v_string_descriptor(raw: bytes, field_name: str, descriptor_offset: int) -> dict[str, object]:
    if descriptor_offset + 8 > len(raw):
        return {}
    relative_offset = int.from_bytes(raw[descriptor_offset : descriptor_offset + 4], "little", signed=False)
    length = int.from_bytes(raw[descriptor_offset + 4 : descriptor_offset + 8], "little", signed=False)
    allocated_length = (
        int.from_bytes(raw[descriptor_offset + 8 : descriptor_offset + 12], "little", signed=False)
        if descriptor_offset + 12 <= len(raw)
        else 0
    )
    if length <= 0:
        return {}
    absolute_offset = SAM_V_DATA_BASE_OFFSET + relative_offset
    within_bounds = absolute_offset >= SAM_V_DATA_BASE_OFFSET and absolute_offset + length <= len(raw)
    candidate = {
        "field": field_name,
        "descriptor_offset": descriptor_offset,
        "relative_offset": relative_offset,
        "absolute_offset": absolute_offset,
        "byte_length": length,
        "allocated_length": allocated_length,
        "within_bounds": within_bounds,
        "decoded_text": "",
    }
    if not within_bounds:
        return candidate
    raw_text = raw[absolute_offset : absolute_offset + length]
    try:
        text = raw_text.decode("utf-16le", errors="ignore").rstrip("\x00")
    except UnicodeError:
        text = ""
    if text and is_printable_sam_text(text):
        candidate["decoded_text"] = text
    return candidate


def is_printable_sam_text(text: str) -> bool:
    stripped = text.strip()
    if not stripped:
        return False
    printable = sum(1 for char in stripped if char.isprintable())
    return printable / max(len(stripped), 1) >= 0.85


def apply_sam_binary_decoded_fields(hint: dict[str, object], field_name: str, decoded: dict[str, object]) -> None:
    if field_name == "F":
        timestamps = decoded.get("decoded_timestamps") if isinstance(decoded.get("decoded_timestamps"), dict) else {}
        if not hint.get("last_logon_at") and timestamps.get("last_logon_at"):
            hint["last_logon_at"] = timestamps["last_logon_at"]
        if not hint.get("password_last_set_at") and timestamps.get("password_last_set_at"):
            hint["password_last_set_at"] = timestamps["password_last_set_at"]
        if not hint.get("rid") and decoded.get("rid_hex_candidate"):
            hint["rid"] = decoded["rid_hex_candidate"]
        if decoded.get("user_account_control_flags"):
            hint["uac_flags"] = sorted(set([*list(hint.get("uac_flags") or []), *list(decoded.get("user_account_control_flags") or [])]))
            hint["account_disabled_hint"] = bool(hint.get("account_disabled_hint") or "ACCOUNTDISABLE" in hint["uac_flags"])
    elif field_name == "V":
        layout_fields = decoded.get("layout_string_fields") if isinstance(decoded.get("layout_string_fields"), dict) else {}
        if not hint.get("user_name") and layout_fields.get("user_name"):
            hint["user_name"] = layout_fields["user_name"]
        if not hint.get("profile_path") and layout_fields.get("profile_path"):
            hint["profile_path"] = layout_fields["profile_path"]
        strings = decoded.get("string_candidates") if isinstance(decoded.get("string_candidates"), list) else []
        if strings:
            if not hint.get("user_name"):
                hint["user_name"] = strings[0]
