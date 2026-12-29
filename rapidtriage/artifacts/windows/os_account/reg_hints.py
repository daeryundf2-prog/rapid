"""Collect account, group, service and policy hints from the text of a .reg export."""

from __future__ import annotations

import copy
import hashlib
import re

from ..registry_depth import unescape_reg_string
from .constants import PROFILE_LIST_KEY, SAM_DOMAINS
from .keys import (
    account_name_from_key,
    account_rid_from_key,
    group_name_from_key,
    is_account_lifecycle_key,
    is_sam_user_key,
    lsa_secret_name_from_key,
    mounted_device_from_key,
    mounted_device_from_value_name,
    profile_sid_from_key,
    service_name_from_key,
)
from .sam_values import apply_sam_binary_decoded_fields, decode_sam_binary_field
from .values import (
    byte_entropy,
    canonical_sid,
    decode_reg_expand_sz,
    decode_sid,
    parse_int,
    parse_reg_binary,
    parse_timestamp_value,
    registry_value_type_label,
    split_name_list,
    split_sid_list,
    undecoded_value_reason,
    user_account_control_flags,
)


def parse_registry_hints(text: str) -> dict[str, object]:
    hints = {
        "computer_names": set(),
        "local_account_authorities": set(),
        "sam_domain_sids": set(),
        "time_zones": set(),
        "profile_sids": set(),
        "unresolved_profile_keys": {},
        "admin_group_hints": set(),
        "last_boot_times": set(),
        "shutdown_times": set(),
        "current_control_sets": set(),
        "services": {},
        "mounted_devices": {},
        "lsa_policy_locations": {},
        "privilege_assignments": {},
        "group_memberships": {},
        "account_lifecycle_hints": {},
        "undecoded_values": [],
    }
    current_key = ""
    # WHY: .reg file format: octets go on after ",\"; the files that .NET installs also break right after "hex:\".
    text = re.sub(
        r"(,|=hex(?:\([a-f0-9]+\))?:)\\\r?\n[ \t]*(?=[a-f0-9]{2}(?:,|[ \t]*\r?$))", r"\1", text, flags=re.MULTILINE | re.IGNORECASE
    )
    ansi = text.startswith("REGEDIT4")
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            current_key = line.strip("[]")
            if current_key.startswith("-"):
                current_key = ""  # WHY: .reg file format: "[-key]" deletes the key, so it names no account that the machine has.
                continue
            if profile_key := PROFILE_LIST_KEY.search(current_key):
                sid = canonical_sid(profile_key[1])
                if sid:
                    hints["profile_sids"].add(sid)
                else:
                    reason = "nested-profile-subkey" if "\\" in profile_key[1] else "invalid-profile-sid"
                    hints["unresolved_profile_keys"][current_key] = reason
            if "Administrators" in current_key or current_key.endswith("\\00000220"):
                hints["admin_group_hints"].add(current_key)
            account_name = account_name_from_key(current_key)
            if account_name:
                account_hint_for_key(hints, current_key)["user_name"] = account_name
            register_structural_key_hint(hints, current_key)
            continue
        name, value = parse_reg_value(line, current_key, ansi=ansi)
        if not name or line.endswith("=-"):
            continue
        if reason := undecoded_value_reason(line.split("=", 1)[1].strip()):
            hints["undecoded_values"].append({"key": current_key, "value_name": name, "reason": reason})
        lowered_key = current_key.lower()
        lowered_name = name.lower()
        if lowered_name == "v" and re.fullmatch(SAM_DOMAINS + r"\\Account", current_key, re.IGNORECASE):
            hints["sam_domain_sids"].add(exported_sam_domain_sid(line))
        if lowered_name in {"computername", "hostname"}:
            hints["computer_names"].add(value)
            if lowered_name == "computername" and re.fullmatch(
                r"(?:hkey_local_machine|hklm)\\system\\(?:currentcontrolset|controlset[0-9]{3})"
                r"\\control\\computername\\(?:activecomputername|computername)", lowered_key
            ):
                hints["local_account_authorities"].add(value.lower())
        elif lowered_name in {"timezonekeyname", "standardname", "daylightname"}:
            hints["time_zones"].add(value)
        elif "administrators" in lowered_key:
            hints["admin_group_hints"].add(f"{name}={value}")
        elif lowered_name in {"lastbootuptime", "lastboottime", "systemboottime"}:
            parsed = parse_timestamp_value(value)
            if parsed:
                hints["last_boot_times"].add(parsed)
        elif lowered_name in {"shutdowntime", "lastshutdowntime"}:
            parsed = parse_timestamp_value(value)
            if parsed:
                hints["shutdown_times"].add(parsed)
        if is_account_lifecycle_key(current_key):
            add_account_lifecycle_value(hints, current_key, name, value)
        add_structural_value_hint(hints, current_key, name, value)
    return hints


def consolidate_account_lifecycle_hints(accounts: object) -> list[dict[str, object]]:
    if not isinstance(accounts, dict):
        return []
    names_by_rid: dict[str, set[str]] = {}
    for account in accounts.values():
        if isinstance(account, dict) and account_name_from_key(str(account.get("key") or "")) and account.get("rid"):
            names_by_rid.setdefault(str(account["rid"]), set()).add(str(account["user_name"]).lower())
    merged: dict[tuple[str, str], dict[str, object]] = {}
    for account in accounts.values():
        if not isinstance(account, dict):
            continue
        # ProfileList and SAM name/RID keys are separate evidence. A shared name
        # alone cannot establish that they belong to the same security principal.
        key = (str(account.get("key") or ""), "")
        if is_sam_user_key(key[0]) and account.get("rid"):
            # WHY: SAM format: a Names key holds the RID, so it names a numbered key whose V value has no readable name.
            names = {str(account["user_name"]).lower()} if account.get("user_name") else names_by_rid.get(str(account["rid"]), set())
            if len(names) == 1:
                key = (str(account["rid"]), *names)
        target = merged.get(key)
        if target is None:
            # Deep copy: the summary row has already yielded these hints; the merges below must not reach them.
            target = merged[key] = copy.deepcopy(account)
        for field in ("user_name", "rid", "profile_path", "created_at", "last_logon_at", "password_last_set_at"):
            if not target.get(field) and account.get(field):
                target[field] = account[field]
        target["account_disabled_hint"] = bool(target.get("account_disabled_hint") or account.get("account_disabled_hint"))
        target["admin_hint"] = bool(target.get("admin_hint") or account.get("admin_hint"))
        target["uac_flags"] = sorted(set([*list(target.get("uac_flags") or []), *list(account.get("uac_flags") or [])]))
        binary_fields = target.setdefault("sam_binary_fields", {})
        if isinstance(binary_fields, dict) and isinstance(account.get("sam_binary_fields"), dict):
            binary_fields.update(account["sam_binary_fields"])
        raw = target.setdefault("raw_fields", {})
        if isinstance(raw, dict) and isinstance(account.get("raw_fields"), dict):
            raw.update(account["raw_fields"])
    return list(merged.values())


def register_structural_key_hint(hints: dict[str, object], key: str) -> None:
    service_name = service_name_from_key(key)
    if service_name:
        service_hint_for_key(hints, key, service_name)
    mounted = mounted_device_from_key(key)
    if mounted:
        hints["mounted_devices"].setdefault(mounted["key"], mounted)
    secret_name = lsa_secret_name_from_key(key)
    if secret_name:
        _secret_hint_for_key(hints, key, secret_name)
    group_name = group_name_from_key(key)
    if group_name:
        _group_hint_for_key(hints, key, group_name)


def add_structural_value_hint(hints: dict[str, object], key: str, name: str, value: str) -> None:
    lowered_name = name.lower()
    service_name = service_name_from_key(key)
    if service_name:
        service = service_hint_for_key(hints, key, service_name)
        if lowered_name == "imagepath":
            service["image_path"] = value
        elif lowered_name == "displayname":
            service["display_name"] = value
        elif lowered_name == "objectname":
            service["object_name"] = value
        elif lowered_name == "start":
            service["start_type"] = value
        elif lowered_name == "type":
            service["service_type"] = value
    mounted = mounted_device_from_key(key)
    if mounted:
        device = hints["mounted_devices"].setdefault(mounted["key"], mounted)
        if lowered_name in {"friendlyname", "deviceDesc".lower(), "mfg"}:
            device["friendly_name"] = value
        if "\\mounteddevices" in key.lower() and name:
            value_device = mounted_device_from_value_name(key, name)
            hints["mounted_devices"].setdefault(value_device["key"], value_device)
    secret_name = lsa_secret_name_from_key(key)
    if secret_name:
        secret = _secret_hint_for_key(hints, key, secret_name)
        values = secret.setdefault("values", {})
        if isinstance(values, dict) and name:
            values[name] = security_secret_value_metadata(name, value)
    if "privilege rights" in key.lower():
        privilege = name if name else key.rsplit("\\", 1)[-1]
        hints["privilege_assignments"][privilege] = {
            "key": key,
            "privilege": privilege,
            "assigned_sids": split_sid_list(value),
        }
    group_name = group_name_from_key(key)
    if group_name:
        group = _group_hint_for_key(hints, key, group_name)
        if lowered_name in {"members", "member", "membersids", "sids"}:
            group["member_sids"] = split_sid_list(value)
            group["member_sids_supplied"] = bool(value.strip())
            group["single_member_sid"] = canonical_sid(value.strip().removeprefix("*"))
        elif lowered_name in {"membernames", "names", "membername"}:
            group["member_names"] = split_name_list(value)
    if key.lower().endswith("\\select") and lowered_name in {"current", "default", "lastknowngood"}:
        parsed = parse_int(value)
        if parsed is not None:
            hints["current_control_sets"].add(f"ControlSet{parsed:03d}:{name}")


def _group_hint_for_key(hints: dict[str, object], key: str, group_name: str) -> dict[str, object]:
    return hints["group_memberships"].setdefault(
        key,
        {"key": key, "group_name": group_name, "member_sids": [], "member_names": []},
    )


def _secret_hint_for_key(hints: dict[str, object], key: str, secret_name: str) -> dict[str, object]:
    return hints["lsa_policy_locations"].setdefault(key, {"key": key, "secret_name": secret_name})


def service_hint_for_key(hints: dict[str, object], key: str, service_name: str) -> dict[str, object]:
    services = hints["services"]
    if not isinstance(services, dict):
        return {}
    return services.setdefault(
        key.lower(),
        {
            "key": key,
            "service_name": service_name,
            "image_path": "",
            "display_name": "",
            "object_name": "",
            "start_type": "",
            "service_type": "",
        },
    )


def security_secret_value_metadata(name: str, value: str) -> dict[str, object]:
    raw = parse_reg_binary(value)
    metadata = {
        "value_name": name,
        "registry_value_type": registry_value_type_label(value),
        "byte_count": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest() if raw else "",
        "entropy": byte_entropy(raw) if raw else 0.0,
        "contains_nonzero_bytes": any(byte != 0 for byte in raw),
        "timestamp_candidate": parse_timestamp_value(value) if name.lower() in {"cupdtime", "oupdtime", "updtime"} else "",
        "metadata_only": True,
        "decrypted": False,
        "decryption_status": "not-attempted",
        "secret_handling_decision": {
            "profile_version": "security-secret-handling-decision-v1",
            "decision": "do-not-decrypt-or-display-secret",
            "allowed_use": "metadata-inventory-only",
            "protected_value_redacted": True,
            "authority_gate": "explicit-legal-authority-and-audit-required-before-decryption",
            "reporting_constraint": (
                "Report value names, hashes, sizes, entropy, and timestamp candidates only; do not report "
                "secret contents unless a separate authority-gated decrypt workflow produced audited output."
            ),
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": ["security-secret-decryption-not-implemented"],
        "validation_note": "SECURITY Policy\\Secrets values are inventoried and hashed, but not decrypted.",
    }
    return metadata


def account_hint_for_key(hints: dict[str, object], key: str) -> dict[str, object]:
    account_hints = hints["account_lifecycle_hints"]
    if not isinstance(account_hints, dict):
        return {}
    hint = account_hints.setdefault(
        key,
        {
            "key": key,
            "rid": account_rid_from_key(key),
            "sid": profile_sid_from_key(key),
            "user_name": account_name_from_key(key),
            "profile_path": "",
            "created_at": "",
            "last_logon_at": "",
            "password_last_set_at": "",
            "account_disabled_hint": False,
            "admin_hint": False,
            "uac_flags": [],
            "sam_binary_fields": {},
            "raw_fields": {},
        },
    )
    return hint if isinstance(hint, dict) else {}


def add_account_lifecycle_value(hints: dict[str, object], key: str, name: str, value: str) -> None:
    hint = account_hint_for_key(hints, key)
    if not hint:
        return
    raw_fields = hint.setdefault("raw_fields", {})
    if isinstance(raw_fields, dict):
        raw_fields[name] = value
    lowered_name = name.lower()
    if lowered_name in {"f", "v"}:
        binary_fields = hint.setdefault("sam_binary_fields", {})
        if isinstance(binary_fields, dict):
            decoded = decode_sam_binary_field(lowered_name.upper(), value)
            binary_fields[lowered_name.upper()] = decoded
            apply_sam_binary_decoded_fields(hint, lowered_name.upper(), decoded)
    if lowered_name == "@" and account_name_from_key(key):
        parsed = parse_int(value)
        if parsed is not None:
            hint["rid"] = f"{parsed:08X}"
    elif lowered_name in {"username", "name", "accountname"} and value:
        hint["user_name"] = value
    elif lowered_name == "profileimagepath":
        hint["profile_path"] = value
    elif "created" in lowered_name:
        hint["created_at"] = parse_timestamp_value(value)
    elif lowered_name in {"lastlogin", "lastlogon", "lastlogontimestamp"}:
        hint["last_logon_at"] = parse_timestamp_value(value)
    elif lowered_name in {"passwordlastset", "pwdlastset"}:
        hint["password_last_set_at"] = parse_timestamp_value(value)
    elif lowered_name in {"disabled", "accountdisabled"}:
        hint["account_disabled_hint"] = value.lower() in {"1", "true", "yes", "disabled"}
    elif lowered_name in {"admincount", "isadministrator", "administrator"}:
        hint["admin_hint"] = value.lower() not in {"", "0", "false", "no"}
    elif lowered_name in {"useraccountcontrol", "uac"}:
        number = parse_int(value)
        if number is not None:
            hint["account_disabled_hint"] = bool(number & 0x2)
            hint["uac_flags"] = user_account_control_flags(number)


def parse_reg_value(line: str, key: str = "", *, ansi: bool = False) -> tuple[str, str]:
    if "=" not in line:
        return "", ""
    raw_name, raw_value = line.split("=", 1)
    name = unescape_reg_string(raw_name.strip().strip('"'))
    value = raw_value.strip()
    # reg.exe encodes a SAM Names RID in the default value's registry type.
    if raw_name.strip() == "@" and account_name_from_key(key) and is_sam_user_key(key):
        rid_type = re.fullmatch(r"hex\(([0-9a-f]{1,8})\):", value, re.IGNORECASE)
        if rid_type:
            return name, str(int(rid_type[1], 16))
    if value.startswith('"') and value.endswith('"'):
        value = unescape_reg_string(value[1:-1])
    elif value.lower().startswith("hex(2):"):
        # WHY: Format rule: a REGEDIT4 export writes REG_EXPAND_SZ in the ANSI code page, a version 5.00 export in UTF-16LE.
        value = decode_reg_expand_sz(value[7:], "cp949" if ansi else "utf-16le")
    elif value.lower().startswith("dword:"):
        parsed = parse_int(value)
        value = str(parsed) if parsed is not None else value
    return name, value


def exported_sam_domain_sid(line: str) -> str:
    # Accept a complete binary Account V value ending in an S-1-5-21-X-Y-Z SID.
    # Skipping malformed hex octets here could manufacture an identity.
    match = re.fullmatch(r'"V"\s*=\s*hex(?:\(3\))?:([0-9a-f]{2}(?:,[0-9a-f]{2})*)', line, re.IGNORECASE)
    if not match:
        return ""
    raw = bytes.fromhex(match[1].replace(",", " "))
    tail = raw[-24:]
    if not tail.startswith(b"\x01\x04\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00"):
        return ""
    return decode_sid(tail)
