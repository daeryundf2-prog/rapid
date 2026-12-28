"""설치 프로그램 (installed-programs) reference view.

WHY: the pure join/classification core, read by an API-time route (api/app/routes_installed_programs.py)
the same way core/user_activity.py is read by routes_user_activity.py, instead of an eager artifact
provider that re-parsed the whole registry/execution trace a second time per run (evidence: the removed
WindowsInstalledProgramsSummaryProvider called collect_cached on both providers again at API-serving time).

Joins registry Uninstall-key program rows (``windows-installed-program`` /
``registry-install-state`` ``ArtifactRecord.details``, see
rapidtriage/artifacts/windows/registry.py:installed_program_records) with execution-trace
rows (Amcache / Prefetch / UserAssist / BAM ``ArtifactRecord.details``, see
rapidtriage/artifacts/windows/execution.py) by executable name/path, assigns a status, a
small risk-tag keyword table, and a system-component flag, following the row/type-set
pattern already used for anti-forensics flagging
(rapidtriage/core/triage_rules/antiforensics.py: ``INSTALL_TYPES``/``TRACE_TYPES``).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from .triage_rules.base import extension, split_windows_path
from .triage_rules.execution import unpacked_by_a_program

# WHY: same remote-control product keys matched against file paths in
# rapidtriage/artifacts/windows/system.py (REMOTE_CONTROL_PRODUCTS), reused instead of a new list.
REMOTE_ACCESS_NAME_TERMS: tuple[str, ...] = (
    "anydesk",
    "teamviewer",
    "rustdesk",
    "chrome remote desktop",
    "splashtop",
    "ultraviewer",
    "supremo",
    "zoho assist",
)

# WHY: client names already recognized by rapidtriage/artifacts/cloud_sync.py (OneDrive, Dropbox) and
# rapidtriage/artifacts/p2p.py (qBittorrent/uTorrent/BitTorrent/FrostWire/eMule), plus common archiver
# names, reused here as the one keyword set for an "data can leave through here" path.
EXFIL_PATH_NAME_TERMS: tuple[str, ...] = (
    "onedrive",
    "dropbox",
    "google drive",
    "icloud",
    "mega",
    "mybox",
    "ndrive",
    "webhard",
    "웹하드",
    "qbittorrent",
    "utorrent",
    "bittorrent",
    "frostwire",
    "emule",
    "7-zip",
    "winrar",
    "alzip",
    "반디집",
)

# WHY: a short, documented keyword list for 국내외 금융/인증 소프트웨어 명칭; no existing rapidtriage
# source record or schema covers this risk category, so it is new and scoped to this view only.
FINANCIAL_NAME_TERMS: tuple[str, ...] = (
    "nprotect",
    "veraport",
    "wizvera",
    "delfino",
    "keypair",
    "안전거래",
    "공동인증",
    "금융인증",
    "뱅킹",
    "banking",
)

RISK_TAG_REMOTE_ACCESS = "외부 접속·파일 전송 가능"
RISK_TAG_EXFIL_PATH = "외부 반출 경로"
RISK_TAG_FINANCIAL = "금전 거래"

# WHY: one small table maps a program/executable name (from the registry/execution source record) to its risk tags; documented above per tag.
RISK_TAG_KEYWORDS: dict[str, tuple[str, ...]] = {
    RISK_TAG_REMOTE_ACCESS: REMOTE_ACCESS_NAME_TERMS,
    RISK_TAG_EXFIL_PATH: EXFIL_PATH_NAME_TERMS,
    RISK_TAG_FINANCIAL: FINANCIAL_NAME_TERMS,
}

# WHY: publisher text is the one row identity field every registry Uninstall row reliably carries to
# tell a Windows/Microsoft system component from a user-installed program (DisplayName alone is not enough).
SYSTEM_COMPONENT_PUBLISHER_TERMS: tuple[str, ...] = ("microsoft corporation", "microsoft")

STATUS_INSTALLED = "설치됨"
STATUS_TRACE_ONLY = "흔적만"
STATUS_REMOVED = "제거됨"

MATCH_EXACT_PATH = "exact-path"
MATCH_NAME_ONLY = "name-only"
MATCH_NONE = "no-execution-match"


def _norm(value: object) -> str:
    return str(value or "").strip()


def _basename(path: object) -> str:
    text = _norm(path).replace("/", "\\")
    return text.rsplit("\\", 1)[-1].casefold()


def risk_tags_for_name(name: str) -> list[str]:
    """Risk tags whose keyword table matches a substring of ``name`` (casefolded)."""
    folded = name.casefold()
    return [tag for tag, terms in RISK_TAG_KEYWORDS.items() if any(term in folded for term in terms)]


def is_system_component(publisher: str) -> bool:
    folded = publisher.strip().casefold()
    return any(folded == term or folded.startswith(f"{term} ") for term in SYSTEM_COMPONENT_PUBLISHER_TERMS)


def _execution_executable_name_and_path(row: Mapping[str, object]) -> tuple[str, str]:
    """``(basename, path)`` an execution-trace row offers, across the field names each trace kind uses
    (rapidtriage/core/triage_rules/antiforensics.py:row_candidates documents the same field names)."""
    artifact_type = _norm(row.get("artifact_type"))
    if artifact_type == "prefetch-file":
        path = ""
        name = _norm(row.get("executable_hint") or row.get("header_executable_name") or row.get("filename_executable_hint"))
    else:
        path = _norm(row.get("executable_path") or row.get("full_path"))
        name = _norm(row.get("decoded_name") or row.get("display_path") or row.get("application")) or _basename(path)
    return _basename(name) or _basename(path), path


# WHY: evidence semantics: only these rows record a run. The time of an Amcache row is its key's last write and that of a
# ShimCache row is the program file's modified time.
RUN_TIME_FIELDS: dict[str, str] = {
    "prefetch-file": "timestamp",
    "userassist-schema-entry": "timestamp",
    "bam-schema-entry": "timestamp",
    "bam-entry": "timestamp",
    "execution-pca": "last_run_at",
}
RUN_COUNT_SOURCES: dict[str, str] = {"prefetch-file": "Prefetch", "userassist-schema-entry": "UserAssist"}


def _execution_run_count_and_last_run(row: Mapping[str, object]) -> tuple[int, str]:
    time_field = RUN_TIME_FIELDS.get(_norm(row.get("artifact_type")))
    if time_field is None:
        return 0, ""
    return int(row.get("run_counter") or row.get("run_count") or 0), _norm(row.get(time_field))


def _is_program_trace(row: Mapping[str, object]) -> bool:
    """WHY: ShimCache artifacts list every file Windows looked at: its own components, icon and shell DLLs and what
    setup programs unpacked. Only an executable elsewhere is evidence of a program."""
    if _norm(row.get("artifact_type")) != "shimcache-schema-entry":
        return True
    path = _norm(row.get("executable_path"))
    in_windows = split_windows_path(path)[1].startswith("windows\\")
    return extension(path) == "exe" and not in_windows and not unpacked_by_a_program(path)


@dataclass
class InstalledProgramRow:
    name: str
    publisher: str
    category: str
    status: str
    install_time: str
    uninstall_time: str
    last_run: str
    run_counts: dict[str, int]
    risk_tags: list[str]
    is_system_component: bool
    linked_trace_count: int
    match_basis: str
    source_keys: list[str] = field(default_factory=list)
    count_unknown: bool = False

    @property
    def run_count(self) -> int | None:
        """The run count when one source states it; ``None`` when several do: each counts the same runs in its
        own way, so neither their sum nor one of them is the number of runs."""
        if self.count_unknown and not self.run_counts:
            return None
        return next(iter(self.run_counts.values()), 0) if len(self.run_counts) < 2 else None

    def as_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "publisher": self.publisher,
            "category": self.category,
            "status": self.status,
            "install_time": self.install_time,
            "uninstall_time": self.uninstall_time,
            "last_run": self.last_run,
            "run_count": self.run_count,
            "run_counts": dict(self.run_counts),
            "risk_tags": list(self.risk_tags),
            "is_system_component": self.is_system_component,
            "linked_trace_count": self.linked_trace_count,
            "match_basis": self.match_basis,
        }


def build_installed_program_rows(
    registry_rows: Sequence[Mapping[str, object]],
    execution_rows: Sequence[Mapping[str, object]],
) -> list[InstalledProgramRow]:
    """One row per program: registry Uninstall-key rows joined to execution-trace rows by
    executable name/path (best effort; ``match_basis`` states how), plus execution-only rows left
    over as 흔적만 entries.

    ``registry_rows`` are ``windows-installed-program`` / ``registry-install-state`` details
    (``display_name``, ``publisher``, ``install_date``, ``install_location`` or
    ``uninstall_string``, optional ``category``); an optional ``uninstall_time`` set by the caller
    from separate uninstall evidence (e.g. an MSI/Installer eventlog entry) is the only source of
    ``STATUS_REMOVED`` here -- the registry Uninstall key itself is deleted on removal, so this
    function never infers an uninstall timestamp from a registry row alone.

    ``execution_rows`` are Amcache / Prefetch / UserAssist / BAM details with an ``artifact_type``
    key added by the caller (the field names read differ per kind; see
    ``_execution_executable_name_and_path``).
    """
    exec_by_path: dict[str, list[int]] = {}
    exec_by_name: dict[str, list[int]] = {}
    for index, row in enumerate(execution_rows):
        name, path = _execution_executable_name_and_path(row)
        if path:
            exec_by_path.setdefault(path.casefold(), []).append(index)
        if name:
            exec_by_name.setdefault(name, []).append(index)

    def aggregate(indexes: Sequence[int]) -> tuple[dict[str, int], str]:
        run_counts: dict[str, int] = {}
        last_run = ""
        counters: dict[tuple[str, str, str], int] = {}
        for index in indexes:
            count, stamp = _execution_run_count_and_last_run(execution_rows[index])
            if count:
                artifact_type = _norm(execution_rows[index].get("artifact_type"))
                source = RUN_COUNT_SOURCES.get(artifact_type, artifact_type)
                if source == "UserAssist":
                    row = execution_rows[index]
                    key = tuple(_norm(row.get(k)).casefold() for k in ("user_sid", "guid", "raw_value_name"))
                    counters[key] = max(count, counters.get(key, 0))
                    run_counts[source] = sum(counters.values())
                else:
                    run_counts[source] = run_counts.get(source, 0) + count
            last_run = max(last_run, stamp)
        return run_counts, last_run

    def unknown(indexes: Sequence[int]) -> bool:
        return any(execution_rows[i].get("artifact_type") == "userassist-schema-entry"
                   and execution_rows[i].get("run_counter") in ("", None) for i in indexes)

    paths = {name: {p.casefold() for i in ids if (p := _execution_executable_name_and_path(execution_rows[i])[1])}
             for name, ids in exec_by_name.items()}
    programs: list[InstalledProgramRow] = []
    matched: set[int] = set()
    for row in registry_rows:
        display_name = _norm(row.get("display_name"))
        if not display_name:
            continue
        candidate_path = _norm(row.get("install_location")) or _norm(row.get("uninstall_string"))
        candidate_name = _basename(candidate_path) or _basename(display_name)
        match_basis = MATCH_NONE
        indexes: list[int] = []
        if candidate_path and candidate_path.casefold() in exec_by_path:
            indexes = exec_by_path[candidate_path.casefold()]
            match_basis = MATCH_EXACT_PATH
        elif candidate_name and candidate_name in exec_by_name and len(paths[candidate_name]) <= 1:
            indexes = exec_by_name[candidate_name]
            match_basis = MATCH_NAME_ONLY
        matched.update(indexes)
        run_counts, last_run = aggregate(indexes)
        uninstall_time = _norm(row.get("uninstall_time"))
        publisher = _norm(row.get("publisher"))
        programs.append(
            InstalledProgramRow(
                name=display_name,
                publisher=publisher,
                category=_norm(row.get("category")) or "기타",
                status=STATUS_REMOVED if uninstall_time else STATUS_INSTALLED,
                install_time=_norm(row.get("install_date")),
                uninstall_time=uninstall_time,
                last_run=last_run,
                run_counts=run_counts,
                count_unknown=unknown(indexes),
                risk_tags=risk_tags_for_name(f"{display_name} {candidate_name}"),
                is_system_component=is_system_component(publisher),
                linked_trace_count=len(indexes),
                match_basis=match_basis,
                source_keys=[_norm(row.get("program_key")) or display_name],
            )
        )

    # WHY: an execution-trace source record no registry Uninstall row claimed is a trace-only program
    # (removed, or never registered -- e.g. a portable executable); still surfaced per the 흔적만 status spec.
    unmatched_by_name: dict[tuple[str, str], list[int]] = {}
    for index, row in enumerate(execution_rows):
        if index in matched or not _is_program_trace(row):
            continue
        name, _path = _execution_executable_name_and_path(row)
        if not name:
            continue
        unmatched_by_name.setdefault((name, _path.casefold() if len(paths[name]) > 1 else ""), []).append(index)

    for (name, _), indexes in unmatched_by_name.items():
        run_counts, last_run = aggregate(indexes)
        programs.append(
            InstalledProgramRow(
                name=name.rsplit(".", 1)[0],
                publisher="",
                category="기타",
                status=STATUS_TRACE_ONLY,
                install_time="",
                uninstall_time="",
                last_run=last_run,
                run_counts=run_counts,
                count_unknown=unknown(indexes),
                risk_tags=risk_tags_for_name(name),
                is_system_component=False,
                linked_trace_count=len(indexes),
                match_basis=MATCH_NAME_ONLY,
                source_keys=[name],
            )
        )

    return programs


def hidden_system_component_count(rows: Iterable[InstalledProgramRow]) -> int:
    return sum(1 for row in rows if row.is_system_component)


def build_installed_program_summary(
    rows: Sequence[InstalledProgramRow], *, include_system: bool = False
) -> dict[str, object]:
    """{total, hidden_system_component_count, status_counts, risk_tag_counts} over ``rows``
    (``include_system=False`` drops system-component rows from the counts, matching the view's
    hidden-by-default default; ``hidden_system_component_count`` always counts every row)."""
    visible = rows if include_system else [row for row in rows if not row.is_system_component]
    status_counts: dict[str, int] = {}
    for row in visible:
        status_counts[row.status] = status_counts.get(row.status, 0) + 1
    risk_tag_counts: dict[str, int] = {}
    for row in visible:
        for tag in row.risk_tags:
            risk_tag_counts[tag] = risk_tag_counts.get(tag, 0) + 1
    return {
        "total": len(visible),
        "hidden_system_component_count": hidden_system_component_count(rows),
        "status_counts": [{"status": status, "count": count} for status, count in status_counts.items()],
        "risk_tag_counts": [{"tag": tag, "count": count} for tag, count in risk_tag_counts.items()],
    }


def filter_installed_program_rows(
    rows: Sequence[InstalledProgramRow], *, include_system: bool = False
) -> list[InstalledProgramRow]:
    """``rows`` with system-component rows left out unless ``include_system`` is set (grid paging)."""
    return list(rows) if include_system else [row for row in rows if not row.is_system_component]
