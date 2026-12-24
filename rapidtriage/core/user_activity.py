"""User-activity aggregation (사용자 행위): known artifact rows -> (time, user, action, target, app, direct|inferred, basis).

WHY: One table over several artifact kinds (shellbags, UserAssist, browser history, eventlog logon
sessions, USB device install, recycle bin) answers "who did what" without opening each kind's own
grid; this module is the pure mapping/classification core so it can be unit-tested with synthetic
rows, with a thin FastAPI route (routes_user_activity.py) doing the run-output I/O.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

# WHY: Action category ids mirror the model's artifact evidence categories, not UI labels.

DOCUMENT_OPEN = "document-open"
PROGRAM_EXECUTION = "program-execution"
WEB_VISIT = "web-visit"
DOWNLOAD = "download"
USB_CONNECT = "usb-connect"
LOGON = "logon"
FILE_DELETE = "file-delete"

ACTION_CATEGORY_LABELS: dict[str, str] = {
    DOCUMENT_OPEN: "문서 열람",
    PROGRAM_EXECUTION: "프로그램 실행",
    WEB_VISIT: "웹 방문",
    DOWNLOAD: "다운로드",
    USB_CONNECT: "USB 연결",
    LOGON: "로그온",
    FILE_DELETE: "파일 삭제",
}

# WHY: Fixed order keeps 0-count categories listed, so the artifact evidence set stays complete.
ACTION_CATEGORY_ORDER: tuple[str, ...] = (
    DOCUMENT_OPEN,
    PROGRAM_EXECUTION,
    WEB_VISIT,
    DOWNLOAD,
    USB_CONNECT,
    LOGON,
    FILE_DELETE,
)


@dataclass(frozen=True)
class ArtifactActionRule:
    """One artifact_type's action-category mapping and where to read its grid fields.

    WHY: Every parser (os_account.py, browser.py, eventlog.py, ...) writes its own field names into
    ``details``; a candidate-field chain (first present field wins) keeps this table a plain
    lookup instead of one branch per artifact schema.
    """

    category: str
    time_fields: tuple[str, ...]
    target_fields: tuple[str, ...]
    app_fields: tuple[str, ...] = ()
    app_literal: str | None = None
    required_field: str = ""
    basis_note: str = ""
    time_zone: str = ""


# WHY: ShimCache and Amcache artifacts store the file's or the key's last-written time, never a run time.
_NOT_A_RUN_RECORD = "존재 흔적(실행 시각 아님)"
_REGISTRY_TIME = ("timestamp",)
_REGISTRY_TARGET = ("activity_value", "key")
_REGISTRY_DOCUMENT = ArtifactActionRule(
    DOCUMENT_OPEN, _REGISTRY_TIME, _REGISTRY_TARGET, ("program",), app_literal="Windows Explorer"
)
_REGISTRY_RUN = ArtifactActionRule(PROGRAM_EXECUTION, _REGISTRY_TIME, _REGISTRY_TARGET, app_literal="Windows Explorer")
_REGISTRY_URL = ArtifactActionRule(WEB_VISIT, _REGISTRY_TIME, _REGISTRY_TARGET, app_literal="Internet Explorer")

# WHY: registry-user-activity artifact rows carry many key families in ``user_activity_category``; the ones
# absent here (persistence, search words, clipboard, mounts) record none of the listed actions.
REGISTRY_ACTIVITY_RULES: dict[str, ArtifactActionRule] = {
    "recent-document": _REGISTRY_DOCUMENT,
    "file-dialog-mru": _REGISTRY_DOCUMENT,
    "file-dialog-folder-mru": _REGISTRY_DOCUMENT,
    "typed-path": _REGISTRY_DOCUMENT,
    "run-dialog-mru": _REGISTRY_RUN,
    "execution": _REGISTRY_RUN,
    "typed-url": _REGISTRY_URL,
    "browser-typed-url": _REGISTRY_URL,
}


# WHY: Keyed by kind then artifact_type so the route reads only the run-output schema it needs.
ARTIFACT_ACTION_MAP: dict[str, dict[str, ArtifactActionRule | Mapping[str, ArtifactActionRule]]] = {
    "recent-files": {
        "recent-shortcut": ArtifactActionRule(
            DOCUMENT_OPEN,
            ("target_accessed_at",),
            ("target_path", "entry_name"),
            app_literal="Windows Explorer",
        ),
    },
    "windows-shellbags": {
        "shellbag-entry": ArtifactActionRule(
            DOCUMENT_OPEN, ("timestamp", "key_last_written_at"), ("shell_path",), app_literal="Windows Explorer"
        ),
    },
    "windows-registry": {
        "registry-user-activity": REGISTRY_ACTIVITY_RULES,
    },
    "windows-execution": {
        "userassist-schema-entry": ArtifactActionRule(
            PROGRAM_EXECUTION, ("timestamp",), ("executable_path", "display_path", "decoded_name")
        ),
        "bam-schema-entry": ArtifactActionRule(PROGRAM_EXECUTION, ("timestamp",), ("executable_path",)),
        "shimcache-schema-entry": ArtifactActionRule(
            PROGRAM_EXECUTION, (), ("executable_path",), basis_note=_NOT_A_RUN_RECORD
        ),
        "amcache-schema-row": ArtifactActionRule(
            PROGRAM_EXECUTION, (), ("executable_path", "program_name"), ("program_name",), basis_note=_NOT_A_RUN_RECORD
        ),
    },
    "windows-prefetch": {
        "prefetch-file": ArtifactActionRule(
            PROGRAM_EXECUTION,
            ("timestamp",),
            ("executable_reference_path", "executable_hint", "header_executable_name"),
            ("header_executable_name", "executable_hint"),
        ),
    },
    "browser": {
        # WHY: the per-database summary row shares this artifact_type and has no url column.
        "browser-history": ArtifactActionRule(WEB_VISIT, ("timestamp",), ("url",), ("browser",), required_field="url"),
        "browser-download": ArtifactActionRule(
            DOWNLOAD, ("timestamp", "started_at"), ("target_path", "source_url", "url"), ("browser",)
        ),
    },
    "windows-system": {
        # WHY: SetupAPI log format: section times are wall-clock text of a zone the log does not state.
        "usb-setupapi-device": ArtifactActionRule(
            USB_CONNECT,
            ("first_install_at", "install_at"),
            ("usb_instance_id", "product"),
            app_literal="USB",
            time_zone="local-unknown",
        ),
    },
    "windows-filesystem": {
        "recycle-bin-entry": ArtifactActionRule(
            FILE_DELETE, ("deleted_at",), ("original_path",), app_literal="Windows Explorer"
        ),
    },
    "eventlog": {
        "eventlog-logon-session": ArtifactActionRule(
            LOGON, ("started_at",), ("logon_type", "workstation_name"), app_literal="winlogon"
        ),
    },
}

# WHY: These fields are the artifact record's own evidence of the user (direct, per the model).
_DIRECT_USER_FIELDS: tuple[str, ...] = (
    "target_user_name",
    "user_name",
    "hive_user",
    "profile_owner",
    "account_name",
    "user",
    "webcache_user",
)
_DIRECT_SID_FIELDS: tuple[str, ...] = ("user_sid", "sid", "owner_sid", "sid_hint")
# WHY: A per-user profile path is itself artifact evidence of the owning account (direct, per the model).
_PROFILE_PATH_RE = re.compile(r"[\\/]Users[\\/]([^\\/]+)[\\/]", re.IGNORECASE)
_SID_RE = re.compile(r"^S-1-5-21-\d+-\d+-\d+-\d+$|^S-1-5-\d+$", re.IGNORECASE)


def _first_present(details: Mapping[str, object], fields: Sequence[str]) -> str:
    for name in fields:
        value = details.get(name)
        if value not in (None, ""):
            return str(value)
    return ""


def _field_of(details: Mapping[str, object], fields: Sequence[str], value: str) -> str:
    for name in fields:
        if str(details.get(name) or "") == value:
            return name
    return fields[0] if fields else ""


def _path_in_evidence(source_path: str, evidence_root: str) -> str:
    """``source_path`` without the examiner's own folders in front of the evidence.

    WHY: ``source_path`` is an absolute path on the examiner's machine, so evidence kept below
    ``/Users/<examiner>`` would otherwise name the examiner as the user of every such row.
    """
    path = source_path.replace("\\", "/")
    for prefix in (evidence_root, os.path.expanduser("~")):
        folder = prefix.replace("\\", "/").rstrip("/")
        if folder and path.casefold().startswith(f"{folder}/".casefold()):
            return path[len(folder) :]
    return path


def classify_user(details: Mapping[str, object], evidence_root: str = "") -> tuple[str, bool, str]:
    """``(user_raw, direct, basis)`` of one row's ``details``.

    WHY: Direct = the artifact record itself names the user (eventlog TargetUserName, a hive's
    profile owner, a per-user profile path); inferred = attributed only by a weaker heuristic hint
    (``inferred_user_hint``), matching the model's 직접/추정 split.
    """
    direct_name = _first_present(details, _DIRECT_USER_FIELDS)
    if direct_name:
        return direct_name, True, _field_of(details, _DIRECT_USER_FIELDS, direct_name)
    direct_sid = _first_present(details, _DIRECT_SID_FIELDS)
    if direct_sid.upper().startswith("S-1-"):
        return direct_sid, True, _field_of(details, _DIRECT_SID_FIELDS, direct_sid)
    source_path = _first_present(details, ("source_path", "path"))
    if source_path:
        match = _PROFILE_PATH_RE.search(_path_in_evidence(source_path, evidence_root))
        if match:
            return match.group(1), True, "per-user profile path"
    inferred = _first_present(details, ("inferred_user_hint",))
    if inferred:
        return inferred, False, "휴리스틱 추정(경로 패턴)"
    return "", False, ""


@dataclass(frozen=True)
class ActivityRow:
    time: str
    user_raw: str
    user_display: str
    action: str
    action_label: str
    target: str
    app: str
    direct: bool
    basis: str
    time_zone: str = ""


def build_sid_name_map(account_rows: Iterable[Mapping[str, object]]) -> dict[str, str]:
    """SID -> display name from windows-os-account rows (``user_name``/``sid`` or ``profile_sid``).

    WHY: SAM account and user-profile rows (rapidtriage/artifacts/windows/os_account.py) are the
    run's only source tying a raw SID to the account it names; without this map every SID-only row
    (no ``user_name`` of its own) would show a SID instead of the account name the model requires.
    """
    mapping: dict[str, str] = {}
    for row in account_rows:
        details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
        name = str(details.get("user_name") or details.get("user_name_candidate") or "").strip()
        if not name:
            continue
        for sid_key in ("sid", "profile_sid"):
            sid = str(details.get(sid_key) or "").strip()
            if sid:
                mapping[sid] = name
    return mapping


def display_name(user_raw: str, sid_name_map: Mapping[str, str]) -> str:
    """Account name for ``user_raw`` (never a raw SID when a name is known; the SID stays the tooltip)."""
    if not user_raw:
        return ""
    return sid_name_map.get(user_raw, user_raw)


def classify_row(
    artifact_type: str, kind: str, row: Mapping[str, object], evidence_root: str = ""
) -> ActivityRow | None:
    """One run-output row (``{artifact_type, details}``) -> an :class:`ActivityRow`, or ``None``
    when it is not a 사용자 행위 source (no rule in :data:`ARTIFACT_ACTION_MAP`)."""
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    rule = ARTIFACT_ACTION_MAP.get(kind, {}).get(artifact_type)
    if isinstance(rule, Mapping):
        rule = rule.get(str(details.get("user_activity_category") or ""))
    if rule is None or (rule.required_field and rule.required_field not in details):
        return None
    user_raw, direct, basis = classify_user(details, evidence_root)
    if rule.basis_note:
        basis = f"{basis or artifact_type} · {rule.basis_note}"
    time = _first_present(details, rule.time_fields)
    app = _first_present(details, rule.app_fields) or rule.app_literal or ""
    return ActivityRow(
        time=time,
        time_zone=rule.time_zone if time else "",
        user_raw=user_raw,
        user_display=user_raw,
        action=rule.category,
        action_label=ACTION_CATEGORY_LABELS[rule.category],
        target=_first_present(details, rule.target_fields),
        app=app,
        direct=direct,
        basis=basis or artifact_type,
    )


def aggregate_user_activity(
    activity_rows: Sequence[ActivityRow],
    sid_name_map: Mapping[str, str],
    *,
    user: str | None = None,
    action: str | None = None,
) -> dict[str, object]:
    """``{categories: [{id, label, count, direct_count, inferred_count}, ...], rows: [...]}``
    (model §3): every category of :data:`ACTION_CATEGORY_ORDER` is listed even with 0 rows;
    ``user``/``action`` filter the grid rows (the chips always count the whole run)."""
    resolved = [
        ActivityRow(
            time=row.time,
            user_raw=row.user_raw,
            user_display=display_name(row.user_raw, sid_name_map),
            action=row.action,
            action_label=row.action_label,
            target=row.target,
            app=row.app,
            direct=row.direct,
            basis=row.basis,
            time_zone=row.time_zone,
        )
        for row in activity_rows
    ]
    categories: list[dict[str, object]] = []
    for action_id in ACTION_CATEGORY_ORDER:
        of_action = [row for row in resolved if row.action == action_id]
        categories.append(
            {
                "id": action_id,
                "label": ACTION_CATEGORY_LABELS[action_id],
                "count": len(of_action),
                "direct_count": sum(1 for row in of_action if row.direct),
                "inferred_count": sum(1 for row in of_action if not row.direct),
            }
        )
    filtered = resolved
    if user:
        filtered = [row for row in filtered if row.user_display == user or row.user_raw == user]
    if action:
        filtered = [row for row in filtered if row.action == action]
    rows = [
        {
            "time": row.time,
            "time_zone": row.time_zone,
            "user": row.user_display,
            "user_sid": row.user_raw if _SID_RE.match(row.user_raw) else None,
            "action": row.action,
            "action_label": row.action_label,
            "target": row.target,
            "app": row.app,
            "direct": row.direct,
            "basis": row.basis,
        }
        for row in filtered
    ]
    return {"categories": categories, "rows": rows}
