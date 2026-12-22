"""OS account, execution, user activity and system artifact field comparison."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .field_aliases import (
    EXECUTION_ARTIFACT_FIELD_ALIASES,
    OS_ACCOUNT_FIELD_ALIASES,
    SYSTEM_ARTIFACT_FIELD_ALIASES,
    USER_ACTIVITY_FIELD_ALIASES,
)
from .field_diff import compare_ntfs_field_indexes
from .limits import (
    MAX_EXECUTION_ARTIFACT_FIELD_DIFF_ROWS,
    MAX_OS_ACCOUNT_FIELD_DIFF_ROWS,
    MAX_SYSTEM_ARTIFACT_FIELD_DIFF_ROWS,
    MAX_USER_ACTIVITY_FIELD_DIFF_ROWS,
)
from .normalize import (
    first_value,
    normalize_boolish,
    normalize_field_value,
    normalize_guidish,
    normalize_hash_value,
    normalize_key,
    normalize_ntfs_file_name,
    normalize_ntfs_list,
    normalize_sid,
    normalize_windows_identity,
    ntfs_int_value,
    ntfs_path_value,
    registry_path_value,
)


def os_account_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_OS_ACCOUNT_FIELD_DIFF_ROWS]:
        keys = os_account_key_variants(row)
        if not keys:
            continue
        fields = os_account_normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def os_account_key_variants(row: Mapping[str, object]) -> list[str]:
    sid = normalize_sid(first_value(row, OS_ACCOUNT_FIELD_ALIASES["sid"]))
    rid = ntfs_int_value(row, OS_ACCOUNT_FIELD_ALIASES["rid"])
    account_name = normalize_windows_identity(first_value(row, OS_ACCOUNT_FIELD_ALIASES["account_name"]))
    group_name = normalize_windows_identity(first_value(row, OS_ACCOUNT_FIELD_ALIASES["group_name"]))
    privilege_name = normalize_windows_identity(first_value(row, OS_ACCOUNT_FIELD_ALIASES["privilege_name"]))
    secret_name = normalize_windows_identity(first_value(row, OS_ACCOUNT_FIELD_ALIASES["lsa_secret_name"]))
    keys: list[str] = []
    if sid:
        keys.append(normalize_key(f"os-account-sid:{sid}"))
    if rid:
        keys.append(normalize_key(f"os-account-rid:{rid}"))
        if account_name:
            keys.append(normalize_key(f"os-account-rid-name:{rid}:{account_name}"))
    if account_name:
        keys.append(normalize_key(f"os-account-name:{account_name}"))
    if sid and group_name:
        keys.append(normalize_key(f"os-account-group:{sid}:{group_name}"))
    if account_name and group_name:
        keys.append(normalize_key(f"os-account-group:{account_name}:{group_name}"))
    if sid and privilege_name:
        keys.append(normalize_key(f"os-account-privilege:{sid}:{privilege_name}"))
    if account_name and privilege_name:
        keys.append(normalize_key(f"os-account-privilege:{account_name}:{privilege_name}"))
    if secret_name:
        keys.append(normalize_key(f"os-account-secret:{secret_name}"))
    return list(dict.fromkeys(keys))


def os_account_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for canonical, aliases in OS_ACCOUNT_FIELD_ALIASES.items():
        if canonical == "sid":
            value = normalize_sid(first_value(row, aliases))
        elif canonical == "rid":
            value = ntfs_int_value(row, aliases)
        elif canonical in {"account_name", "group_name", "privilege_name", "lsa_secret_name"}:
            value = normalize_windows_identity(first_value(row, aliases))
        elif canonical == "admin_status":
            value = normalize_boolish(first_value(row, aliases))
        elif canonical == "uac_flags":
            value = normalize_ntfs_list(first_value(row, aliases))
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def execution_artifact_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_EXECUTION_ARTIFACT_FIELD_DIFF_ROWS]:
        keys = execution_artifact_key_variants(row)
        if not keys:
            continue
        fields = execution_artifact_normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def execution_artifact_key_variants(row: Mapping[str, object]) -> list[str]:
    family = infer_execution_artifact_family(row)
    executable_path = ntfs_path_value(row, EXECUTION_ARTIFACT_FIELD_ALIASES["executable_path"])
    user_sid = normalize_sid(first_value(row, EXECUTION_ARTIFACT_FIELD_ALIASES["user_sid"]))
    sha1 = normalize_hash_value(first_value(row, EXECUTION_ARTIFACT_FIELD_ALIASES["sha1"]))
    source_key = registry_path_value(row, EXECUTION_ARTIFACT_FIELD_ALIASES["source_key"])
    source_value = normalize_windows_identity(first_value(row, EXECUTION_ARTIFACT_FIELD_ALIASES["source_value"]))
    if not family:
        return []
    keys: list[str] = []
    if executable_path:
        keys.append(normalize_key(f"execution:{family}:path:{executable_path}"))
    if user_sid and executable_path:
        keys.append(normalize_key(f"execution:{family}:sid-path:{user_sid}:{executable_path}"))
    if sha1:
        keys.append(normalize_key(f"execution:{family}:sha1:{sha1}"))
    if source_key and source_value:
        keys.append(normalize_key(f"execution:{family}:source:{source_key}:{source_value}"))
    elif source_key:
        keys.append(normalize_key(f"execution:{family}:source:{source_key}"))
    return list(dict.fromkeys(keys))


def execution_artifact_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    family = infer_execution_artifact_family(row)
    if not family:
        return {}
    fields: dict[str, str] = {"artifact_family": family}
    for canonical, aliases in EXECUTION_ARTIFACT_FIELD_ALIASES.items():
        if canonical == "artifact_family":
            value = family
        elif canonical == "executable_path":
            value = ntfs_path_value(row, aliases)
        elif canonical == "user_sid":
            value = normalize_sid(first_value(row, aliases))
        elif canonical == "sha1":
            value = normalize_hash_value(first_value(row, aliases))
        elif canonical == "source_key":
            value = registry_path_value(row, aliases)
        elif canonical == "source_value":
            value = normalize_windows_identity(first_value(row, aliases))
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def infer_execution_artifact_family(row: Mapping[str, object]) -> str:
    explicit = first_value(row, EXECUTION_ARTIFACT_FIELD_ALIASES["artifact_family"])
    explicit_text = normalize_field_value(explicit) if explicit is not None else ""
    haystack = " ".join(
        str(value)
        for key, value in row.items()
        if key.lower().endswith(("artifact_type", "parser", "source_path", "path", "source_key", "key_path"))
    ).lower()
    combined = f"{explicit_text} {haystack}"
    if "amcache" in combined:
        return "amcache"
    if "shimcache" in combined or "appcompatcache" in combined or "appcompat" in combined:
        return "shimcache"
    if "bam" in combined:
        return "bam"
    if "dam" in combined:
        return "dam"
    return ""


def compare_os_account_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="os_account_field_index",
        mode="os-account-sam-security-system-field-diff",
        key_name="os_account_key",
        row_limit=MAX_OS_ACCOUNT_FIELD_DIFF_ROWS,
    )


def compare_execution_artifact_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="execution_artifact_field_index",
        mode="execution-artifact-amcache-shimcache-bam-dam-field-diff",
        key_name="execution_artifact_key",
        row_limit=MAX_EXECUTION_ARTIFACT_FIELD_DIFF_ROWS,
    )


def user_activity_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_USER_ACTIVITY_FIELD_DIFF_ROWS]:
        keys = user_activity_key_variants(row)
        if not keys:
            continue
        fields = user_activity_normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def user_activity_key_variants(row: Mapping[str, object]) -> list[str]:
    family = infer_user_activity_family(row)
    if not family:
        return []
    app_id = normalize_windows_identity(first_value(row, USER_ACTIVITY_FIELD_ALIASES["app_id"]))
    entry_id = ntfs_int_value(row, USER_ACTIVITY_FIELD_ALIASES["entry_id"])
    target_path = ntfs_path_value(row, USER_ACTIVITY_FIELD_ALIASES["target_path"])
    file_name = normalize_ntfs_file_name(first_value(row, USER_ACTIVITY_FIELD_ALIASES["file_name"]))
    source_path = ntfs_path_value(row, USER_ACTIVITY_FIELD_ALIASES["source_path"])
    source_offset = ntfs_int_value(row, USER_ACTIVITY_FIELD_ALIASES["source_offset"])
    bag_path = ntfs_path_value(row, USER_ACTIVITY_FIELD_ALIASES["bag_path"])
    mru_order = ntfs_int_value(row, USER_ACTIVITY_FIELD_ALIASES["mru_order"])
    tracker_guid = normalize_guidish(first_value(row, USER_ACTIVITY_FIELD_ALIASES["tracker_guid"]))
    keys: list[str] = []
    if app_id and entry_id:
        keys.append(normalize_key(f"user-activity:{family}:app-entry:{app_id}:{entry_id}"))
    if app_id and target_path:
        keys.append(normalize_key(f"user-activity:{family}:app-target:{app_id}:{target_path}"))
    if target_path:
        keys.append(normalize_key(f"user-activity:{family}:target:{target_path}"))
    if file_name and source_path:
        keys.append(normalize_key(f"user-activity:{family}:file-source:{file_name}:{source_path}"))
    if source_path and source_offset:
        keys.append(normalize_key(f"user-activity:{family}:source-offset:{source_path}:{source_offset}"))
    if bag_path and mru_order:
        keys.append(normalize_key(f"user-activity:{family}:bag-mru:{bag_path}:{mru_order}"))
    if bag_path:
        keys.append(normalize_key(f"user-activity:{family}:bag:{bag_path}"))
    if tracker_guid:
        keys.append(normalize_key(f"user-activity:{family}:tracker:{tracker_guid}"))
    return list(dict.fromkeys(keys))


def user_activity_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    family = infer_user_activity_family(row)
    if not family:
        return {}
    fields: dict[str, str] = {"artifact_family": family}
    for canonical, aliases in USER_ACTIVITY_FIELD_ALIASES.items():
        if canonical == "artifact_family":
            value = family
        elif canonical in {"entry_id", "source_offset", "mru_order", "access_count"}:
            value = ntfs_int_value(row, aliases)
        elif canonical in {"target_path", "source_path", "bag_path"}:
            value = ntfs_path_value(row, aliases)
        elif canonical == "file_name":
            value = normalize_ntfs_file_name(first_value(row, aliases))
        elif canonical == "tracker_guid":
            value = normalize_guidish(first_value(row, aliases))
        elif canonical in {"app_id", "volume_name", "shell_item_type"}:
            value = normalize_windows_identity(first_value(row, aliases))
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def infer_user_activity_family(row: Mapping[str, object]) -> str:
    explicit = first_value(row, USER_ACTIVITY_FIELD_ALIASES["artifact_family"])
    explicit_text = normalize_field_value(explicit) if explicit is not None else ""
    haystack = " ".join(
        str(value)
        for key, value in row.items()
        if key.lower().endswith(("artifact_type", "parser", "source_path", "path", "source_file", "sourcefile", "kind"))
    ).lower()
    combined = f"{explicit_text} {haystack}"
    if "jumplist" in combined or "jump list" in combined or "destlist" in combined or "jlecmd" in combined or "automaticdestinations" in combined or "customdestinations" in combined:
        return "jumplist"
    if "shellbag" in combined or "bagmru" in combined or "sbecmd" in combined:
        return "shellbags"
    if "prefetch" in combined or "pecmd" in combined:
        return "prefetch"
    if "lnk" in combined or "shelllink" in combined:
        return "lnk"
    return ""


def compare_user_activity_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="user_activity_field_index",
        mode="user-activity-jumplist-shellbags-prefetch-lnk-field-diff",
        key_name="user_activity_key",
        row_limit=MAX_USER_ACTIVITY_FIELD_DIFF_ROWS,
    )


def system_artifact_field_index(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    index: dict[str, dict[str, str]] = {}
    for row in rows[:MAX_SYSTEM_ARTIFACT_FIELD_DIFF_ROWS]:
        keys = system_artifact_key_variants(row)
        if not keys:
            continue
        fields = system_artifact_normalized_fields(row)
        if fields:
            for key in keys:
                index.setdefault(key, fields)
    return index


def system_artifact_key_variants(row: Mapping[str, object]) -> list[str]:
    family = infer_system_artifact_family(row)
    if not family:
        return []
    task_uri = ntfs_path_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["task_uri"])
    command = ntfs_path_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["command"])
    principal = normalize_windows_identity(first_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["principal"]))
    threat_name = normalize_windows_identity(first_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["threat_name"]))
    source_ip = normalize_windows_identity(first_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["source_ip"]))
    destination_ip = normalize_windows_identity(first_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["destination_ip"]))
    destination_port = ntfs_int_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["destination_port"])
    protocol = normalize_windows_identity(first_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["protocol"]))
    application_name = normalize_windows_identity(first_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["application_name"]))
    exception_code = normalize_windows_identity(first_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["exception_code"]))
    wmi_consumer = normalize_windows_identity(first_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["wmi_consumer"]))
    wmi_filter = normalize_windows_identity(first_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["wmi_filter"]))
    source_path = ntfs_path_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["source_path"])
    keys: list[str] = []
    if family == "task":
        if task_uri:
            keys.append(normalize_key(f"system:{family}:task:{task_uri}"))
        if task_uri and command:
            keys.append(normalize_key(f"system:{family}:task-command:{task_uri}:{command}"))
        if command and principal:
            keys.append(normalize_key(f"system:{family}:principal-command:{principal}:{command}"))
    elif family == "defender":
        if threat_name:
            keys.append(normalize_key(f"system:{family}:threat:{threat_name}"))
        if threat_name and source_path:
            keys.append(normalize_key(f"system:{family}:threat-source:{threat_name}:{source_path}"))
    elif family == "firewall":
        if destination_ip and destination_port:
            keys.append(normalize_key(f"system:{family}:dst:{destination_ip}:{destination_port}:{protocol}"))
        if source_ip and destination_ip and destination_port:
            keys.append(normalize_key(f"system:{family}:tuple:{source_ip}:{destination_ip}:{destination_port}:{protocol}"))
    elif family == "wer":
        if application_name and exception_code:
            keys.append(normalize_key(f"system:{family}:app-exception:{application_name}:{exception_code}"))
        if application_name:
            keys.append(normalize_key(f"system:{family}:app:{application_name}"))
    elif family == "wmi":
        if wmi_consumer:
            keys.append(normalize_key(f"system:{family}:consumer:{wmi_consumer}"))
        if wmi_filter:
            keys.append(normalize_key(f"system:{family}:filter:{wmi_filter}"))
        if command:
            keys.append(normalize_key(f"system:{family}:command:{command}"))
    if source_path:
        keys.append(normalize_key(f"system:{family}:source:{source_path}"))
    return list(dict.fromkeys(keys))


def system_artifact_normalized_fields(row: Mapping[str, object]) -> dict[str, str]:
    family = infer_system_artifact_family(row)
    if not family:
        return {}
    fields: dict[str, str] = {"artifact_family": family}
    for canonical, aliases in SYSTEM_ARTIFACT_FIELD_ALIASES.items():
        if canonical == "artifact_family":
            value = family
        elif canonical in {"task_uri", "command", "source_path"}:
            value = ntfs_path_value(row, aliases)
        elif canonical == "destination_port":
            value = ntfs_int_value(row, aliases)
        else:
            raw = first_value(row, aliases)
            value = normalize_field_value(raw) if raw is not None and str(raw).strip() else ""
        if value:
            fields[canonical] = value
    return fields


def infer_system_artifact_family(row: Mapping[str, object]) -> str:
    explicit = first_value(row, SYSTEM_ARTIFACT_FIELD_ALIASES["artifact_family"])
    explicit_text = normalize_field_value(explicit) if explicit is not None else ""
    haystack = " ".join(
        str(value)
        for key, value in row.items()
        if key.lower().endswith(("artifact_type", "parser", "source_path", "path", "source_file", "kind"))
    ).lower()
    combined = f"{explicit_text} {haystack}"
    if "task" in combined or "scheduled" in combined:
        return "task"
    if "defender" in combined or "microsoft-windows-windows defender" in combined or "mplog" in combined:
        return "defender"
    if "firewall" in combined or "pfirewall" in combined:
        return "firewall"
    if "wer" in combined or "windows error reporting" in combined:
        return "wer"
    if "wmi" in combined or "objects.data" in combined:
        return "wmi"
    return ""


def compare_system_artifact_fields(
    rapid_dataset: Mapping[str, object],
    reference_dataset: Mapping[str, object],
) -> dict[str, object]:
    return compare_ntfs_field_indexes(
        rapid_dataset,
        reference_dataset,
        index_key="system_artifact_field_index",
        mode="system-artifact-task-defender-firewall-wer-wmi-field-diff",
        key_name="system_artifact_key",
        row_limit=MAX_SYSTEM_ARTIFACT_FIELD_DIFF_ROWS,
    )
