"""User-activity aggregation (사용자 행위): known artifact rows -> (time, user, action, target, app, direct|inferred, basis).

WHY: One table over several artifact kinds (shellbags, UserAssist, browser history, eventlog logon
sessions, USB device install, recycle bin) answers "who did what" without opening each kind's own
grid; this module is the pure mapping/classification core so it can be unit-tested with synthetic
rows, with a thin FastAPI route (routes_user_activity.py) doing the run-output I/O.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import PureWindowsPath

from .evidence_zone import field_time_zone

# WHY: Action category ids mirror the model's artifact evidence categories, not UI labels.

DOCUMENT_OPEN = "document-open"
FOLDER_OPEN = "folder-open"
PROGRAM_EXECUTION = "program-execution"
PROGRAM_PRESENCE = "program-presence"
WEB_VISIT = "web-visit"
DOWNLOAD = "download"
USB_CONNECT = "usb-connect"
LOGON = "logon"
FILE_DELETE = "file-delete"

ACTION_CATEGORY_LABELS: dict[str, str] = {
    DOCUMENT_OPEN: "문서 열람",
    FOLDER_OPEN: "폴더 열람",
    PROGRAM_EXECUTION: "프로그램 실행",
    PROGRAM_PRESENCE: "프로그램 존재 흔적(실행 증거 아님)",
    WEB_VISIT: "웹 방문",
    DOWNLOAD: "다운로드",
    USB_CONNECT: "USB 연결",
    LOGON: "로그온",
    FILE_DELETE: "파일 삭제",
}

# WHY: Fixed order keeps 0-count categories listed, so the artifact evidence set stays complete.
ACTION_CATEGORY_ORDER: tuple[str, ...] = (
    DOCUMENT_OPEN,
    FOLDER_OPEN,
    PROGRAM_EXECUTION,
    PROGRAM_PRESENCE,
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

    ``time_fields`` hold the time of the action itself. A time of something else (the opened file's own
    modified time, a key's last write) goes to ``other_times`` with the label that says what it is.
    ``when`` = (field, accepted values): other rows of the type are no such action; ``unless`` names the values that are none.
    ``needs_any``: a row with none of these fields filled records no action.
    """

    category: str
    time_fields: tuple[str, ...]
    target_fields: tuple[str, ...]
    app_fields: tuple[str, ...] = ()
    app_literal: str | None = None
    other_times: tuple[tuple[str, str], ...] = ()
    when: tuple[str, tuple[object, ...]] | None = None
    needs_any: tuple[str, ...] = ()
    unless: tuple[str, tuple[object, ...]] | None = None

    def accepts(self, details: Mapping[str, object]) -> bool:
        if self.when is not None and details.get(self.when[0]) not in self.when[1]:
            return False
        if self.unless is not None and details.get(self.unless[0]) in self.unless[1]:
            return False
        return not self.needs_any or any(details.get(name) for name in self.needs_any)


_TARGET_MODIFIED = (("target_modified_at", "대상 파일 수정 시각"),)

# WHY: Keyed by kind then artifact_type so the route reads only the run-output schema it needs.
ARTIFACT_ACTION_MAP: dict[str, dict[str, tuple[ArtifactActionRule, ...]]] = {
    "recent-files": {
        # WHY: evidence semantics: the header times of a shortcut are the target file's own times; the
        # shortcut does not record when the document was opened, so that time stays empty.
        "recent-shortcut": (
            ArtifactActionRule(
                FOLDER_OPEN, (), ("target_path", "entry_hint"), app_literal="Windows Explorer",
                other_times=(("target_modified_at", "대상 폴더 수정 시각"),), when=("target_is_directory", (True,)),
            ),
            ArtifactActionRule(
                DOCUMENT_OPEN, (), ("target_path", "entry_hint"), app_literal="Windows Explorer", other_times=_TARGET_MODIFIED
            ),
        ),
        # WHY: evidence semantics: only a DestList entry records a use; pinned and task links do not.
        "jumplist-entry": (
            ArtifactActionRule(
                DOCUMENT_OPEN,
                ("destlist_last_modified_at",),
                ("target_path", "destlist_path"),
                ("application_name", "application_id_hash"),
                other_times=_TARGET_MODIFIED,
                when=("destlist_entry_present", (True,)),
            ),
        ),
    },
    "windows-shellbags": {
        "shellbag-entry": (
            ArtifactActionRule(
                FOLDER_OPEN,
                (),
                ("shell_path",),
                app_literal="Windows Explorer",
                other_times=(("key_last_written_at", "셸백 키 기록 시각"),),
                needs_any=("shell_path",),
                # WHY: evidence semantics: the item of a file (a ZIP opened as a folder has one too) does not say that a folder was opened.
                unless=("item_kind", ("file",)),
            ),
        ),
    },
    "windows-registry": {
        # WHY: evidence semantics: ``timestamp`` is set only on the entry the key time belongs to (head of the MRU list).
        "registry-user-activity": (
            ArtifactActionRule(
                DOCUMENT_OPEN,
                ("timestamp",),
                ("activity_value",),
                app_literal="Windows Explorer",
                when=("user_activity_category", ("recent-document",)),
                needs_any=("activity_value",),
            ),
            ArtifactActionRule(
                WEB_VISIT,
                ("timestamp",),
                ("activity_value",),
                app_literal="Internet Explorer",
                when=("user_activity_category", ("typed-url",)),
                needs_any=("activity_value",),
            ),
            ArtifactActionRule(
                PROGRAM_EXECUTION,
                ("timestamp",),
                ("activity_value",),
                app_literal="실행 창(RunMRU)",
                when=("user_activity_category", ("run-dialog-mru",)),
                needs_any=("activity_value",),
            ),
        ),
        "windows-usb-device": (
            ArtifactActionRule(
                USB_CONNECT,
                ("last_arrival_at",),
                ("friendly_name", "device_class_id", "serial_number"),
                app_literal="USB",
                other_times=(("first_install_at", "처음 설치 시각"), ("install_at", "설치 시각")),
            ),
        ),
    },
    "windows-execution": {
        # WHY: evidence semantics: an entry without a run time and with run counter 0 records no run.
        "userassist-schema-entry": (
            ArtifactActionRule(
                PROGRAM_EXECUTION, ("timestamp",), ("executable_path", "display_path"), needs_any=("timestamp", "run_counter")
            ),
        ),
        "bam-entry": (
            ArtifactActionRule(PROGRAM_EXECUTION, ("timestamp",), ("executable_path",), needs_any=("timestamp", "executable_path")),
        ),
        "bam-schema-entry": (
            ArtifactActionRule(PROGRAM_EXECUTION, ("timestamp",), ("executable_path",), needs_any=("timestamp",)),
        ),
        # WHY: evidence semantics: ShimCache and Amcache prove that the file was present, not that it ran.
        "shimcache-schema-entry": (
            ArtifactActionRule(
                PROGRAM_PRESENCE,
                (),
                ("executable_path", "packaged_app"),
                other_times=(("timestamp", "프로그램 파일 수정 시각"),),
                needs_any=("executable_path", "packaged_app"),
            ),
        ),
        "amcache-schema-row": (
            ArtifactActionRule(
                PROGRAM_PRESENCE,
                (),
                ("executable_path", "product_name"),
                other_times=(("key_last_written_at", "Amcache 항목 기록 시각"),),
                needs_any=("executable_path", "product_name"),
            ),
        ),
    },
    "windows-prefetch": {
        "prefetch-file": (
            ArtifactActionRule(PROGRAM_EXECUTION, ("last_run_at",), ("executable_path", "executable_hint"), ("executable_hint",),
                # WHY: evidence semantics: the name of a file whose layout is not known does not show that the program ran.
                needs_any=("last_run_at", "last_run_times", "run_count", "header_executable_name"),
            ),
        ),
    },
    "browser": {
        "browser-visit": (ArtifactActionRule(WEB_VISIT, ("timestamp",), ("url",), ("browser",)),),
        # WHY: evidence rows: Chromium and Firefox visits are ``browser-visit`` rows; only WebCache has none.
        "browser-history": (
            ArtifactActionRule(
                WEB_VISIT,
                ("last_visited_at", "accessed_at"),
                ("url",),
                ("browser",),
                when=("row_kind", ("webcache-history",)),
            ),
            ArtifactActionRule(
                WEB_VISIT,
                ("accessed_at",),
                ("url",),
                ("browser",),
                other_times=(("last_visited_local_at", "마지막 방문 시각(PC 현지 시각)"),),
                when=("row_kind", ("webcache-history-period",)),
            ),
        ),
        "browser-download": (ArtifactActionRule(DOWNLOAD, ("started_at",), ("target_path", "url"), ("browser",)),),
    },
    "windows-system": {
        # WHY: evidence semantics: SetupAPI records the installation of a device, not a connection.
        "usb-setupapi-device": (
            ArtifactActionRule(
                USB_CONNECT,
                (),
                ("product", "usb_instance_id"),
                app_literal="USB",
                other_times=(("first_install_at", "처음 설치 시각"),),
            ),
        ),
    },
    "windows-filesystem": {
        "recycle-bin-entry": (
            ArtifactActionRule(FILE_DELETE, ("deleted_at",), ("original_path", "recycle_id"), app_literal="Windows Explorer"),
        ),
    },
    "eventlog": {
        "eventlog-logon-session": (
            ArtifactActionRule(
                LOGON,
                ("started_at",),
                ("workstation_name", "source_ip", "computer"),
                app_literal="winlogon",
                other_times=(("ended_at", "로그오프 시각"),),
            ),
        ),
    },
}

# WHY: These fields are the artifact record's own evidence of the user (direct, per the model).
_DIRECT_USER_FIELDS: tuple[str, ...] = (
    "target_user_name",
    "user_name",
    "user",
    "hive_user",
    "profile_owner",
    "account_name",
)
_DIRECT_SID_FIELDS: tuple[str, ...] = ("user_sid", "sid", "owner_sid", "sid_hint")
_SID_RE = re.compile(r"^S-1-12-1-\d+-\d+-\d+-\d+$|^S-1-5-21-\d+-\d+-\d+-\d+$|^S-1-5-\d+$", re.IGNORECASE)


@functools.lru_cache(maxsize=4096)
def profile_owner(source_path: str, evidence_roots: tuple[str, ...]) -> str:
    """Name of the profile folder that holds ``source_path``, counted below the evidence root; ``""`` when unknown.

    WHY: evidence attribution: a copy under ``C:\\Users\\<examiner>\\case`` names the examiner, not the evidence user.
    """
    from ..artifacts.windows.common import evidence_profile_folder

    for root in evidence_roots:
        folder = evidence_profile_folder(PureWindowsPath(source_path), PureWindowsPath(root))
        if folder is not None:
            return folder.name
    return ""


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


def classify_user(details: Mapping[str, object], evidence_roots: tuple[str, ...] = ()) -> tuple[str, bool, str]:
    """``(user_raw, direct, basis)`` of one row's ``details``.

    WHY: Direct = the artifact record itself names the user (eventlog TargetUserName, a hive's
    profile owner, a per-user profile path); inferred = attributed only by a weaker heuristic hint
    (``inferred_user_hint``), matching the model's 직접/추정 split.
    """
    direct_name = _first_present(details, _DIRECT_USER_FIELDS)
    if direct_name:
        return direct_name, True, _field_of(details, _DIRECT_USER_FIELDS, direct_name)
    for name in _DIRECT_SID_FIELDS:
        sid = str(details.get(name) or "")
        if _SID_RE.match(sid):
            return sid, True, name
    if details.get("source_format") == "reg" or str(details.get("source_format", "")).startswith("reg-export"):
        return "", False, ""
    source_path = _first_present(details, ("source_path", "path"))
    owner = profile_owner(source_path, evidence_roots) if source_path else ""
    if owner:
        return owner, True, "per-user profile path"
    inferred = _first_present(details, ("inferred_user_hint",))
    if inferred:
        return inferred, False, "휴리스틱 추정(경로 패턴)"
    return "", False, ""


@dataclass(frozen=True, slots=True)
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
    other_time: str = ""
    other_time_label: str = ""
    time_zone: str = ""
    other_time_zone: str = ""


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
    artifact_type: str, kind: str, row: Mapping[str, object], evidence_roots: tuple[str, ...] = ()
) -> ActivityRow | None:
    """One run-output row (``{artifact_type, details}``) -> an :class:`ActivityRow`, or ``None``
    when no rule of :data:`ARTIFACT_ACTION_MAP` accepts it (not a 사용자 행위 source)."""
    rules = ARTIFACT_ACTION_MAP.get(kind, {}).get(artifact_type, ())
    if not rules:
        return None
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    if kind == "recent-files":
        # WHY: Older Jump List artifacts contain the profile folder name without a template flag.
        from ..artifacts.windows.recent_files.constants import TEMPLATE_PROFILE_NAMES

        template = details.get("profile_template")
        if template is True or (template is None and str(details.get("user", "")).lower() in TEMPLATE_PROFILE_NAMES):
            return None
    rule = next((item for item in rules if item.accepts(details)), None)
    if rule is None:
        return None
    user_raw, direct, basis = classify_user(details, evidence_roots)
    target = _first_present(details, rule.target_fields)
    category = rule.category
    if category == WEB_VISIT and target.lower().startswith("file:"):
        # WHY: evidence semantics: browser history also keeps local files that were opened, which are no web visits.
        category = DOCUMENT_OPEN
    other = next(((name, label) for name, label in rule.other_times if details.get(name)), ("", ""))
    if artifact_type == "jumplist-entry":
        if details.get("destlist_path_conflict"):
            target = str(details["destlist_path"])
            other = ("", "")
        elif details.get("target_is_directory") is True:
            category = FOLDER_OPEN
    time_field = next((name for name in rule.time_fields if details.get(name) not in (None, "")), "")
    app = rule.app_literal or _first_present(details, rule.app_fields)
    return ActivityRow(
        time=_first_present(details, rule.time_fields),
        user_raw=user_raw,
        user_display=user_raw,
        action=category,
        action_label=ACTION_CATEGORY_LABELS[category],
        target=target,
        app=app,
        direct=direct,
        basis=basis or artifact_type,
        other_time=str(details[other[0]]) if other[0] else "",
        other_time_label=other[1],
        time_zone=(field_time_zone(artifact_type, details, time_field) or "") if time_field else "",
        other_time_zone=(field_time_zone(artifact_type, details, other[0]) or "") if other[0] else "",
    )


def aggregate_user_activity(
    activity_rows: Sequence[ActivityRow],
    sid_name_map: Mapping[str, str],
    *,
    user: str | None = None,
    action: str | None = None,
) -> dict[str, object]:
    """``{categories: [{id, label, count, direct_count, inferred_count, unknown_count}, ...], rows: [...]}``
    (model §3): every category of :data:`ACTION_CATEGORY_ORDER` is listed even with 0 rows;
    ``user``/``action`` filter the grid rows (the chips always count the whole run)."""
    resolved = [replace(row, user_display=display_name(row.user_raw, sid_name_map)) for row in activity_rows]
    categories: list[dict[str, object]] = []
    for action_id in ACTION_CATEGORY_ORDER:
        of_action = [row for row in resolved if row.action == action_id]
        categories.append(
            {
                "id": action_id,
                "label": ACTION_CATEGORY_LABELS[action_id],
                "count": len(of_action),
                "direct_count": sum(1 for row in of_action if row.direct),
                "inferred_count": sum(1 for row in of_action if row.user_raw and not row.direct),
                "unknown_count": sum(1 for row in of_action if not row.user_raw),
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
            "user": row.user_display,
            "user_sid": row.user_raw if _SID_RE.match(row.user_raw) else None,
            "action": row.action,
            "action_label": row.action_label,
            "target": row.target,
            "app": row.app,
            "direct": row.direct,
            "basis": row.basis,
            "other_time": row.other_time,
            "other_time_label": row.other_time_label,
            "time_zone": row.time_zone,
            "other_time_zone": row.other_time_zone,
        }
        for row in filtered
    ]
    return {"categories": categories, "rows": rows}
