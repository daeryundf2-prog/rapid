"""Opt-in shared workspace authorization for a reviewed subset of console routes.

Authentication identifies the actor. Case grants and the workspace's durable
run-to-case links determine what that actor may retrieve. Unclassified API
routes (including bulk, body-scoped, and administrative routes) are closed.
"""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from fastapi import HTTPException, Request

from ...core.case_access_policy import load_case_access_policy
from ...core.case_db.base import CaseDatabaseError
from ...core.jobs import RunJob, RunJobStore
from .case_workspace import CaseWorkspace, same_output_path

_STATE = "shared_case_access"
_LOG = logging.getLogger(__name__)
_DENIED = "RapidTriage case access is not allowed"

# WHY: match resolved route templates, not request strings. A route with an unreviewed
# secondary resource (for example a caller-chosen database or another run) is absent,
# so a shared token cannot reach evidence outside the granted case.
_WORKSPACE_READ = frozenset({
    "/api/cases/{case_id}", "/api/cases/{case_id}/evidence",
    "/api/cases/{case_id}/runs", "/api/cases/{case_id}/notes",
})
_RUN = "/api/runs/{run_id}"
_RUN_READ = frozenset(_RUN + suffix for suffix in (
    "", "/summary", "/capabilities", "/tree", "/dashboard", "/briefing",
    "/case", "/files", "/docs", "/timeline", "/timeline-histogram", "/artifacts",
    "/columnar-artifacts", "/indicators",
    "/source-preview", "/source-thumbnail", "/source-text", "/source-archive-entries",
    "/source-sqlite-table", "/source-sqlite-wal-preview", "/source-metadata",
    "/processing-snapshot", "/problems", "/report", "/export-context",
))
_RUN_EXPORT = frozenset(_RUN + suffix for suffix in (
    "/source-file", "/source-email-attachment", "/source-hex-range",
    "/outputs/{output_name}/file", "/extract/{name}/file",
    "/case-report/file", "/case-report/file/{format_name}", "/reviewer-bundle/file",
    "/artifact-export/status", "/artifact-export/file", "/artifact-export/manifest", "/export-permission",
))
# WHY: these GET routes hand out evidence or files made from it; download_log records each one per person.
RUN_DOWNLOADS = (_RUN_EXPORT - {_RUN + "/artifact-export/status"}) | {
    _RUN + "/submission-manifest/file", _RUN + "/validation-package/file",
}
_RUN_EXPORT_POST = frozenset(_RUN + suffix for suffix in ("/extract", "/case-report", "/reviewer-bundle", "/artifact-export"))


def _deny() -> HTTPException:
    return HTTPException(status_code=403, detail=_DENIED)


def _load_actor_grants(path: Path, actor: str) -> dict[str, frozenset[str]]:
    """A missing or invalid policy never reuses old rights."""
    try:
        policy = load_case_access_policy(path)
    except (OSError, ValueError):
        _LOG.warning("Unreadable or invalid case access policy; refusing case access")
        return {}
    return {case_id: actors[actor] for case_id, actors in policy.items() if "read" in actors.get(actor, ())}


@dataclass(frozen=True)
class CaseAccess:
    readable_cases: frozenset[str]
    listed_runs: frozenset[str] = frozenset()


def request_case_access(request: Request) -> CaseAccess | None:
    return getattr(request.state, _STATE, None)


def _snapshot_binds_run(snapshot: dict[str, object], store: RunJobStore) -> bool:
    """Compare workspace bookkeeping to the live run, without claiming source byte equality."""
    payload = snapshot.get("snapshot")
    if not isinstance(payload, dict):
        return False
    spec, evidence = payload.get("request"), payload.get("evidence")
    if not isinstance(spec, dict) or not isinstance(evidence, dict):
        return False
    expected_root = spec.get("approved_root") or spec.get("root")
    expected_output = spec.get("output_dir")
    evidence_path = evidence.get("path")
    if not all(isinstance(value, str) and value for value in (expected_root, expected_output, evidence_path)):
        return False
    try:
        job = store.get(str(snapshot["run_id"]))
    except KeyError:
        return False
    output = job.output_dir()
    actual_root = job.request.approved_root or job.request.root
    if output is not None and _holds_other_evidence(store, job, output):
        return False
    return (
        output is not None and bool(actual_root)
        and same_output_path(str(expected_output), str(output))
        and same_output_path(str(expected_root), str(actual_root))
        and same_output_path(str(evidence_path), str(actual_root))
    )


def _holds_other_evidence(store: RunJobStore, job: RunJob, output: Path) -> bool:
    """Whether a run of another evidence source also wrote into ``output``: its files are not only this case's."""
    root = job.request.approved_root or job.request.root
    return any(
        same_output_path(str(other_output), str(output))
        and not same_output_path(str(other.request.approved_root or other.request.root), str(root))
        for other in store.list()
        if other.run_id != job.run_id and (other_output := other.output_dir()) is not None
    )


def _visible_runs(workspace: CaseWorkspace, store: RunJobStore, cases: frozenset[str]) -> frozenset[str]:
    if not cases:
        return frozenset()
    try:
        return frozenset(
            str(snapshot["run_id"]) for snapshot in workspace.intake.snapshots_for_cases(cases)
            if _snapshot_binds_run(snapshot, store)
        )
    except (OSError, CaseDatabaseError, sqlite3.Error):
        raise _deny() from None


def case_access_dependency(policy_file: Path, workspace: CaseWorkspace, store: RunJobStore):
    def authorize(request: Request) -> None:
        route = getattr(request.scope.get("route"), "path_format", "")
        if not route.startswith("/api/"):
            return
        actor = getattr(request.state, "token_actor", None)
        if not isinstance(actor, str) or not actor:
            raise _deny()
        method = request.method
        if method == "GET" and route in {"/api/whoami", "/api/health"}:
            return
        grants = _load_actor_grants(policy_file, actor)
        readable_cases = frozenset(grants)
        if method == "GET" and route in {"/api/cases", "/api/runs"}:
            setattr(request.state, _STATE, CaseAccess(readable_cases, _visible_runs(workspace, store, readable_cases)))
            return
        if method == "GET" and route in _WORKSPACE_READ:
            case_id = request.path_params["case_id"]
            if case_id not in grants:
                raise _deny()
            if route != "/api/cases/{case_id}/notes":
                run_ids = _visible_runs(workspace, store, frozenset({case_id}))
                setattr(request.state, _STATE, CaseAccess(readable_cases, run_ids))
            return
        if method == "GET" and route in _RUN_READ:
            required = "read"
        elif (method == "GET" and route in _RUN_EXPORT) or (method == "POST" and route in _RUN_EXPORT_POST):
            required = "export"
        else:
            raise _deny()
        if "analysis_id" in request.query_params:
            # WHY: an analysis row opens a file under roots the analysis state in the output folder names,
            # so it can be evidence of another case; analyses are not among the reviewed routes.
            raise _deny()
        try:
            snapshot = workspace.intake.get_snapshot(request.path_params["run_id"])
            if (
                snapshot is None or required not in grants.get(str(snapshot["case_id"]), ())
                or not _snapshot_binds_run(snapshot, store)
            ):
                raise _deny()
        except (OSError, CaseDatabaseError, sqlite3.Error):
            raise _deny() from None

    return authorize
