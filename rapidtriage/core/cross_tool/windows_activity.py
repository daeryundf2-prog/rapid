"""OS account, execution, user activity and system artifact field comparison."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from .field_aliases import (
    EXECUTION_ARTIFACT_FIELD_ALIASES,
    OS_ACCOUNT_FIELD_ALIASES,
    SYSTEM_ARTIFACT_FIELD_ALIASES,
    USER_ACTIVITY_FIELD_ALIASES,
)
from .field_diff import build_field_index, compare_ntfs_field_indexes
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
    return build_field_index(
        rows,
        limit=MAX_OS_ACCOUNT_FIELD_DIFF_ROWS,
        key_variants=os_account_key_variants,
        normalized_fields=os_account_normalized_fields,
    )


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
    return build_field_index(
        rows,
        limit=MAX_EXECUTION_ARTIFACT_FIELD_DIFF_ROWS,
        key_variants=execution_artifact_key_variants,
        normalized_fields=execution_artifact_normalized_fields,
    )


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
    return infer_row_family(
        row,
        explicit_aliases=EXECUTION_ARTIFACT_FIELD_ALIASES["artifact_family"],
        names=("artifact_type", "parser"),
        paths=("source_path", "path", "source_key", "key_path"),
        name_markers=(
            ("amcache", r"amcache"),
            ("shimcache", r"shimcache|appcompat"),
            ("bam", r"(?<![a-z])bam"),
            ("dam", r"(?<![a-z])dam(?![a-z])"),
        ),
        path_markers=(
            ("amcache", r"amcache"),
            ("shimcache", r"shimcache|appcompat"),
            ("bam", r"/bam/(?:state|usersettings)|services/bam(?:/|$)"),
            ("dam", r"/dam/(?:state|usersettings)|services/dam(?:/|$)"),
        ),
    )


def infer_row_family(
    row: Mapping[str, object],
    *,
    explicit_aliases: Sequence[str],
    names: tuple[str, ...],
    paths: tuple[str, ...],
    name_markers: Sequence[tuple[str, str]],
    path_markers: Sequence[tuple[str, str]],
) -> str:
    """The family a row states itself, else the one its type and parser names give, else the one its paths give.

    ``*_markers`` are ``(family, pattern)`` in order of precedence. A path holds any user's words (``C:/Users/Adam``),
    so it is asked last and only for the places where the family's evidence lives.
    """

    def text_of(suffixes: tuple[str, ...]) -> str:
        return "\n".join(str(value) for key, value in row.items() if key.lower().endswith(suffixes)).replace("\\", "/").lower()

    explicit = first_value(row, explicit_aliases)
    for text, markers in (
        (normalize_field_value(explicit) if explicit is not None else "", name_markers),
        (text_of(("artifact_type",)), name_markers),
        (text_of(names), name_markers),
        (text_of(paths), path_markers),
    ):
        for family, pattern in markers:
            if re.search(pattern, text, flags=re.MULTILINE):
                return family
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
    return build_field_index(
        rows,
        limit=MAX_USER_ACTIVITY_FIELD_DIFF_ROWS,
        key_variants=user_activity_key_variants,
        normalized_fields=user_activity_normalized_fields,
    )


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
    markers = (
        ("jumplist", r"jump ?list|destlist|jlecmd|automaticdestinations|customdestinations"),
        ("shellbags", r"shellbag|bagmru|sbecmd"),
        ("prefetch", r"prefetch|pecmd"),
        ("lnk", r"lnk|shelllink"),
    )
    return infer_row_family(
        row,
        explicit_aliases=USER_ACTIVITY_FIELD_ALIASES["artifact_family"],
        names=("artifact_type", "parser", "kind"),
        paths=("source_path", "path", "source_file", "sourcefile"),
        name_markers=markers,
        path_markers=markers,
    )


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
    return build_field_index(
        rows,
        limit=MAX_SYSTEM_ARTIFACT_FIELD_DIFF_ROWS,
        key_variants=system_artifact_key_variants,
        normalized_fields=system_artifact_normalized_fields,
    )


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
    return infer_row_family(
        row,
        explicit_aliases=SYSTEM_ARTIFACT_FIELD_ALIASES["artifact_family"],
        names=("artifact_type", "parser", "kind"),
        paths=("source_path", "path", "source_file"),
        name_markers=(
            ("task", r"task|scheduled"),
            ("defender", r"defender|mplog"),
            ("firewall", r"firewall"),
            ("wer", r"(?<![a-z])wer(?:report|fault)?(?![a-z])|windows error reporting"),
            ("wmi", r"(?<![a-z])wmi"),
        ),
        path_markers=(
            ("task", r"/tasks(?:/|$)|taskcache|taskschedul|scheduled"),
            ("defender", r"defender|mplog"),
            ("firewall", r"firewall"),
            ("wer", r"[/-]wer[/-]|\.wer$|windows error reporting"),
            ("wmi", r"-wmi-|/wbem/repository|objects\.data"),
        ),
    )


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
