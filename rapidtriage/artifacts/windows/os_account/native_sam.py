"""Decode accounts and groups of a SAM hive natively (F, V and C values)."""

from __future__ import annotations

import hashlib
from pathlib import Path

from ....core.models import ArtifactRecord
from ..registry import filetime_to_iso_ticks
from .constants import (
    ADMINISTRATORS_SID,
    PARSER_VERSION,
    PRIVILEGED_BUILTIN_SIDS,
    PROVIDER_NAME,
    SAM_V_DATA_BASE_OFFSET,
    SAM_V_STRING_LAYOUT,
)
from .keys import is_privileged_group_name, is_rid_key_name
from .values import decode_sid, decode_sid_list

# ---------------------------------------------------------------------------
# Native SAM decode over the full hive walk (F/V/C values, Names mapping).
# ---------------------------------------------------------------------------

SAM_F_TIMESTAMP_FIELDS = (
    ("last_logon_at", 0x08, "마지막 로그온"),
    ("password_last_set_at", 0x18, "암호 마지막 설정"),
    ("account_expires_at", 0x20, "계정 만료"),
    ("last_failed_logon_at", 0x28, "마지막 로그온 실패"),
)
SAM_V_FIELDS = tuple(
    ("home_directory_drive" if field == "home_drive" else field, descriptor)
    for field, descriptor in SAM_V_STRING_LAYOUT
)
SAM_ACB_FLAGS = {
    0x0001: ("ACB_DISABLED", "계정 사용 안 함"),
    0x0002: ("ACB_HOMDIRREQ", "홈 디렉터리 필요"),
    0x0004: ("ACB_PWNOTREQ", "암호 필요 없음"),
    0x0008: ("ACB_TEMPDUP", "임시 중복 계정"),
    0x0010: ("ACB_NORMAL", "일반 사용자 계정"),
    0x0020: ("ACB_MNS", "MNS 로그온 계정"),
    0x0040: ("ACB_DOMTRUST", "도메인 트러스트 계정"),
    0x0080: ("ACB_WSTRUST", "워크스테이션 트러스트 계정"),
    0x0100: ("ACB_SVRTRUST", "서버 트러스트 계정"),
    0x0200: ("ACB_PWNOEXP", "암호 만료 없음"),
    0x0400: ("ACB_AUTOLOCK", "계정 잠김"),
    0x0800: ("ACB_ENC_TXT_PWD_ALLOWED", "암호화된 텍스트 암호 허용"),
    0x1000: ("ACB_SMARTCARD_REQUIRED", "스마트카드 필요"),
    0x2000: ("ACB_TRUSTED_FOR_DELEGATION", "위임 신뢰"),
    0x4000: ("ACB_NOT_DELEGATED", "위임 불가"),
    0x8000: ("ACB_USE_DES_KEY_ONLY", "DES 키만 사용"),
}
SAM_WELL_KNOWN_RIDS = {
    500: "기본 제공 Administrator",
    501: "기본 제공 Guest",
    503: "DefaultAccount",
    504: "WDAGUtilityAccount",
}
SAM_NEVER_FILETIME = 0x7FFFFFFFFFFFFFFF


def sam_filetime(raw: bytes, offset: int) -> str:
    if offset + 8 > len(raw):
        return ""
    value = int.from_bytes(raw[offset : offset + 8], "little")
    if value in (0, SAM_NEVER_FILETIME):
        return ""
    return filetime_to_iso_ticks(value)


def decode_native_sam_f(raw: bytes) -> dict[str, object]:
    result: dict[str, object] = {"f_size": len(raw)}
    for field, offset, _label in SAM_F_TIMESTAMP_FIELDS:
        result[field] = sam_filetime(raw, offset)
    if len(raw) >= 0x44:
        acb = int.from_bytes(raw[0x38:0x3A], "little")
        result.update(
            {
                "f_rid": int.from_bytes(raw[0x30:0x34], "little"),
                "primary_group_rid": int.from_bytes(raw[0x34:0x38], "little"),
                "acb_flags": acb,
                "acb_flags_hex": f"0x{acb:04x}",
                "acb_flag_names": [name for bit, (name, _ko) in SAM_ACB_FLAGS.items() if acb & bit],
                "acb_flag_labels_ko": [label for bit, (_name, label) in SAM_ACB_FLAGS.items() if acb & bit],
                "account_disabled": bool(acb & 0x0001),
                "account_locked": bool(acb & 0x0400),
                "password_not_required": bool(acb & 0x0004),
                "password_never_expires": bool(acb & 0x0200),
                "country_code": int.from_bytes(raw[0x3C:0x3E], "little"),
                "code_page": int.from_bytes(raw[0x3E:0x40], "little"),
                "failed_logon_count": int.from_bytes(raw[0x40:0x42], "little"),
                "logon_count": int.from_bytes(raw[0x42:0x44], "little"),
            }
        )
    return result


def decode_native_sam_v(raw: bytes) -> dict[str, object]:
    result: dict[str, object] = {"v_size": len(raw)}
    for field, descriptor in SAM_V_FIELDS:
        if descriptor + 8 > len(raw):
            result[field] = ""
            continue
        offset = int.from_bytes(raw[descriptor : descriptor + 4], "little") + SAM_V_DATA_BASE_OFFSET
        length = int.from_bytes(raw[descriptor + 4 : descriptor + 8], "little")
        text = ""
        if length and offset + length <= len(raw):
            text = raw[offset : offset + length].decode("utf-16-le", errors="replace").rstrip("\x00")
        result[field] = text
    for field, descriptor in (("lm_hash_present", 0x9C), ("nt_hash_present", 0xA8)):
        result[field] = sam_hash_present(raw, descriptor)
    return result


def sam_hash_present(raw: bytes, descriptor: int) -> bool | None:
    """Whether the hash entry of a ``V`` value holds a hash; ``None`` when the entry lies outside the value.

    An account without that hash still has the entry header: 4 bytes in revision 1 (SAM_HASH, RC4) and 24
    bytes (key ID, revision, data offset, salt) in revision 2 (SAM_HASH_AES, Windows 10 1607 and later).
    """
    if descriptor + 8 > len(raw):
        return None
    offset = int.from_bytes(raw[descriptor : descriptor + 4], "little") + SAM_V_DATA_BASE_OFFSET
    length = int.from_bytes(raw[descriptor + 4 : descriptor + 8], "little")
    if length <= 4:
        return False
    if offset + length > len(raw):
        return None
    revision = int.from_bytes(raw[offset + 2 : offset + 4], "little")
    return length > (24 if revision == 2 else 4)


def _descriptor_bytes(raw: bytes, base: int, offset_at: int, length_at: int) -> bytes:
    """Bytes of the C-value field whose offset (relative to ``base``) and length sit at the given positions."""
    offset = int.from_bytes(raw[offset_at : offset_at + 4], "little") + base
    length = int.from_bytes(raw[length_at : length_at + 4], "little")
    return raw[offset : offset + length] if length and offset + length <= len(raw) else b""


def decode_sam_alias_c(raw: bytes) -> dict[str, object]:
    """Builtin/Account Aliases\\<RID>\\C: name, comment, member SIDs (data base 0x34)."""
    if len(raw) < 0x34:
        return {}
    member_count = int.from_bytes(raw[0x30:0x34], "little")
    return {
        "rid": int.from_bytes(raw[0:4], "little"),
        "group_name": _descriptor_bytes(raw, 0x34, 0x10, 0x14).decode("utf-16-le", errors="replace"),
        "comment": _descriptor_bytes(raw, 0x34, 0x1C, 0x20).decode("utf-16-le", errors="replace"),
        "member_count": member_count,
        "member_sids": decode_sid_list(_descriptor_bytes(raw, 0x34, 0x28, 0x2C), member_count),
    }


def decode_sam_group_c(raw: bytes) -> dict[str, object]:
    """Domains\\Account\\Groups\\<RID>\\C: name, comment, member RIDs (data base 0x44)."""
    if len(raw) < 0x44:
        return {}
    member_count = int.from_bytes(raw[0x40:0x44], "little")
    members_offset = int.from_bytes(raw[0x38:0x3C], "little") + 0x44
    members = raw[members_offset : members_offset + 4 * member_count]
    member_rids = [int.from_bytes(members[i : i + 4], "little") for i in range(0, len(members) - 3, 4)]
    return {
        "rid": int.from_bytes(raw[4:8], "little"),
        "group_name": _descriptor_bytes(raw, 0x44, 0x20, 0x24).decode("utf-16-le", errors="replace"),
        "comment": _descriptor_bytes(raw, 0x44, 0x2C, 0x30).decode("utf-16-le", errors="replace"),
        "member_count": member_count,
        "member_rids": member_rids,
    }


SAM_GROUP_CONTAINERS = (
    ("builtin-alias", "기본 제공 로컬 그룹(Builtin)", r"SAM\Domains\Builtin\Aliases", decode_sam_alias_c),
    ("account-alias", "로컬 그룹(Account\\Aliases)", r"SAM\Domains\Account\Aliases", decode_sam_alias_c),
    ("account-group", "계정 도메인 그룹(Account\\Groups)", r"SAM\Domains\Account\Groups", decode_sam_group_c),
)


def sam_domain_sid(hive: object) -> str:
    account = hive.open_key(r"SAM\Domains\Account")  # type: ignore[attr-defined]
    value = hive.value(account, "V") if account is not None else None  # type: ignore[attr-defined]
    if value is None:
        return ""
    raw = hive.value_bytes(value)  # type: ignore[attr-defined]
    marker = raw.rfind(b"\x01\x04\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00")
    return decode_sid(raw[marker : marker + 24]) if marker >= 0 else ""


def collect_native_sam_records(path: Path) -> tuple[list[ArtifactRecord], bool]:
    """Decode SAM accounts and groups natively; returns (records, structure_found)."""
    from ..registry import NativeRegistryHive
    from ..registry_engine import with_registry_engine_fields

    hive = NativeRegistryHive.open(path)
    if hive is None:
        return [], False
    try:
        users_key = hive.open_key(r"SAM\Domains\Account\Users")
        if users_key is None:
            return [], False
        source_hashes = {"sha256": hashlib.sha256(hive._data).hexdigest()}
        source_path = str(path.resolve())
        domain_sid = sam_domain_sid(hive)
        accounts = _native_accounts(hive, users_key, domain_sid)
        sid_to_name = {str(item["sid"]): str(item["user_name"]) for item in accounts if item.get("sid")}
        groups = _native_groups(hive, domain_sid, sid_to_name)
        memberships: dict[str, list[str]] = {}
        for group in groups:
            for sid in group.get("member_sids") or []:
                memberships.setdefault(str(sid), []).append(str(group.get("group_name") or ""))
        # WHY: the SID is the forensic identity; localized Windows stores a translated group name (Administratoren).
        admin_sids = {
            sid for group in groups if group["group_sid"] == ADMINISTRATORS_SID for sid in group.get("member_sids") or []
        }
        records = [
            _native_account_record(
                account,
                sorted(memberships.get(str(account.get("sid") or ""), [])),
                path.name,
                source_path,
                source_hashes,
                is_admin=bool(account.get("sid")) and account["sid"] in admin_sids,
            )
            for account in accounts
        ]
        records.extend(_native_group_record(group, path.name, source_path, source_hashes) for group in groups)
        return list(with_registry_engine_fields(records, hive.engine_status)), True
    finally:
        hive.close()


def _native_accounts(hive, users_key, domain_sid: str) -> list[dict[str, object]]:
    """Every RID key below ``Users`` with its decoded F and V values and its ``Names`` entry."""
    names_by_rid: dict[int, tuple[str, str]] = {}
    names_key = hive.subkey(users_key, "Names")
    for name_key in hive.subkeys(names_key) if names_key is not None else []:
        default = hive.value(name_key, "")
        if default is not None:
            names_by_rid[int(default.value_type or 0)] = (str(name_key.name), name_key.last_written_at)
    accounts: list[dict[str, object]] = []
    for rid_key in hive.subkeys(users_key):
        name = str(rid_key.name)
        if not is_rid_key_name(name):
            continue
        rid = int(name, 16)
        values = {str(value.name): hive.value_bytes(value) for value in hive.values(rid_key)}
        f_fields = decode_native_sam_f(values.get("F", b""))
        v_fields = decode_native_sam_v(values.get("V", b""))
        names_entry = names_by_rid.get(rid, ("", ""))
        accounts.append(
            {
                "rid": rid,
                "rid_hex": name.upper(),
                "sid": f"{domain_sid}-{rid}" if domain_sid else "",
                "names_key_name": names_entry[0],
                "names_key_last_written_at": names_entry[1],
                "rid_key_last_written_at": rid_key.last_written_at,
                "well_known_account_ko": SAM_WELL_KNOWN_RIDS.get(rid, ""),
                **v_fields,
                "user_name": str(v_fields.get("user_name") or names_entry[0]),
                **f_fields,
                "key_path": f"HKLM\\SAM\\SAM\\Domains\\Account\\Users\\{name}",
                "key_cell_offset": 4096 + int(rid_key.offset or 0),
            }
        )
    return accounts


def _native_groups(hive, domain_sid: str, sid_to_name: dict[str, str]) -> list[dict[str, object]]:
    """Builtin aliases, local aliases and account-domain groups with their decoded members."""
    groups: list[dict[str, object]] = []
    for scope, scope_ko, relative, decoder in SAM_GROUP_CONTAINERS:
        container = hive.open_key(relative)
        for group_key in hive.subkeys(container) if container is not None else []:
            if not is_rid_key_name(str(group_key.name)):
                continue
            value = hive.value(group_key, "C")
            decoded = decoder(hive.value_bytes(value)) if value is not None else {}
            if not decoded:
                continue
            rid = int(str(group_key.name), 16)
            if scope == "builtin-alias":
                group_sid = f"S-1-5-32-{rid}"
            else:
                group_sid = f"{domain_sid}-{rid}" if domain_sid else ""
            member_sids = list(decoded.get("member_sids") or [])
            if scope == "account-group" and domain_sid:
                member_sids = [f"{domain_sid}-{member}" for member in decoded.get("member_rids") or []]
            groups.append(
                {
                    **decoded,
                    "group_scope": scope,
                    "group_scope_ko": scope_ko,
                    "rid": rid,
                    "rid_hex": str(group_key.name).upper(),
                    "group_sid": group_sid,
                    "member_sids": member_sids,
                    "member_names": [sid_to_name.get(sid, "") for sid in member_sids],
                    "key_path": f"HKLM\\SAM\\{relative}\\{group_key.name}",
                    "key_last_written_at": group_key.last_written_at,
                }
            )
    return groups


def _native_account_record(
    account: dict[str, object],
    member_of: list[str],
    hive_name: str,
    source_path: str,
    source_hashes: dict[str, str],
    *,
    is_admin: bool,
) -> ArtifactRecord:
    last_logon = str(account.get("last_logon_at") or "")
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="windows-sam-account",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-sam-native-hive",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-sam-fv-decoded",
            "reportability": "review",
            "label": "로컬 사용자 계정(SAM)",
            "source_path": source_path,
            "source_format": "registry-hive",
            "source_hashes": source_hashes,
            "hive_name": hive_name,
            **account,
            "group_memberships": member_of,
            "admin_member": is_admin,
            "timestamp": last_logon,
            "timestamp_label": "last_logon" if last_logon else "",
            "timeline_events": [
                {"kind": field, "label_ko": label, "timestamp": account[field]}
                for field, _offset, label in SAM_F_TIMESTAMP_FIELDS
                if account.get(field)
            ],
            "field_labels_ko": {
                "user_name": "사용자 이름",
                "full_name": "전체 이름",
                "comment": "설명",
                "rid": "RID",
                "last_logon_at": "마지막 로그온",
                "password_last_set_at": "암호 마지막 설정",
                "last_failed_logon_at": "마지막 로그온 실패",
                "logon_count": "로그온 횟수",
                "failed_logon_count": "로그온 실패 횟수",
                "acb_flag_labels_ko": "계정 플래그",
                "group_memberships": "소속 그룹",
            },
            "secret_material": "해시·암호 값은 출력하지 않습니다(존재 여부만 표시).",
            "raw_preview": f"{account.get('user_name')} (RID {account.get('rid')}) 로그온 {account.get('logon_count', '')}회",
        },
    )


def _native_group_record(
    group: dict[str, object], hive_name: str, source_path: str, source_hashes: dict[str, str]
) -> ArtifactRecord:
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="windows-sam-group",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-sam-native-hive",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-sam-c-decoded",
            "reportability": "review",
            "label": "로컬 그룹(SAM)",
            "source_path": source_path,
            "source_format": "registry-hive",
            "source_hashes": source_hashes,
            "hive_name": hive_name,
            **group,
            "privileged_group": is_privileged_group_name(str(group.get("group_name") or ""))
            or group["group_sid"] in PRIVILEGED_BUILTIN_SIDS,
            "timestamp": "",
            "raw_preview": f"{group.get('group_name')} 구성원 {group.get('member_count', 0)}명",
        },
    )
