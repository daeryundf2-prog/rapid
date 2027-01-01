"""Opt-in shared workspace authorization for a reviewed subset of console routes.

Authentication identifies the actor. Case grants and the workspace's durable
run-to-case links determine what that actor may retrieve. Unclassified API
routes (including bulk, body-scoped, and administrative routes) are closed.
"""

from __future__ import annotations

import logging
import os
import sqlite3
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from fastapi import HTTPException, Request

from ...core.case_access_policy import CASE_ACCESS_ENV, load_case_access_policy
from ...core.case_db.base import CaseDatabaseError
from ...core.jobs import RunJob, RunJobStore
from ...core.run.profiles import OutputFolderRefused
from .case_workspace import CaseWorkspace, path_keys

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
    "", "/summary", "/capabilities", "/tree", "/dashboard", "/briefing", "/pc-info",
    "/case", "/files", "/docs", "/timeline", "/timeline-histogram", "/artifacts",
    "/indicators", "/source-preview", "/source-thumbnail", "/source-text", "/source-archive-entries",
    "/source-recycled-folder", "/source-embedded-picture",
    "/source-document-look", "/source-document-pane", "/source-document-picture",
    "/source-sqlite-table", "/source-sqlite-wal-preview", "/source-metadata",
    "/processing-snapshot", "/problems", "/export-context", "/selection-export/{export_id}",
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
_RUN_EXPORT_POST = frozenset(_RUN + suffix for suffix in (
    "/extract", "/case-report", "/reviewer-bundle", "/artifact-export", "/selection-export", "/selection-export/{export_id}/cancel",
))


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


def _left_folder_alone(job: RunJob) -> bool:
    """Whether ``job`` ended or waits without having written anything into its output folder."""
    if job.summary is not None:
        return False
    if job.error_type == OutputFolderRefused.__name__:
        return True
    prepared = next((step.get("status") for step in job.steps if step.get("name") == "prepare"), None)
    return job.status in {"queued", "cancelled", "interrupted"} and (job.started_at is None or prepared == "cancelled")


class _FolderEvidence:
    """Which evidence the runs of ``store`` wrote into which output folder, read once per request."""

    def __init__(self, store: RunJobStore, workspace: CaseWorkspace | None = None) -> None:
        self.keys = cache(path_keys)
        self._workspace = workspace
        self._writers: defaultdict[str, dict[str, frozenset[str]]] = defaultdict(dict)
        self.case_of = cache(self._case_of)
        for job in store.list():
            output = None if _left_folder_alone(job) else job.output_dir()
            if output is not None:
                evidence = self.keys(str(job.request.approved_root or job.request.root))
                for key in self.keys(str(output)):
                    self._writers[key][job.run_id] = evidence

    def same(self, left: object, right: object) -> bool:
        return not self.keys(str(left)).isdisjoint(self.keys(str(right)))

    def other_writers(self, output: object, root: object) -> dict[str, frozenset[str]]:
        """The runs of another evidence source than ``root`` that wrote into ``output``, with the keys of that evidence."""
        own = self.keys(str(root))
        return {
            run_id: evidence
            for key in self.keys(str(output))
            for run_id, evidence in self._writers.get(key, {}).items()
            if own.isdisjoint(evidence)
        }

    def _case_of(self, run_id: str, evidence: frozenset[str]) -> str | None:
        """The case a run is linked to with the evidence it really read; ``None`` without such a link."""
        snapshot = self._workspace.intake.get_snapshot(run_id) if self._workspace is not None else None
        payload = snapshot.get("snapshot") if snapshot is not None else None
        item = payload.get("evidence") if isinstance(payload, Mapping) else None
        path = item.get("path") if isinstance(item, Mapping) else None
        if snapshot is None or not isinstance(path, str) or not path or evidence.isdisjoint(self.keys(path)):
            return None
        return str(snapshot["case_id"])

    def holds_other_case(self, output: object, root: object, case_id: object) -> bool:
        """Whether evidence that is not known to belong to ``case_id`` was written into ``output``."""
        return any(
            not isinstance(case_id, str) or self.case_of(run_id, evidence) != case_id
            for run_id, evidence in self.other_writers(output, root).items()
        )


def refuse_folder_of_another_case(
    store: RunJobStore, workspace: CaseWorkspace, output_dir: str | None, root: str, case_id: str | None
) -> None:
    """409 before a run starts in a folder whose results could not be opened under case grants afterwards.

    A run of a case may share a folder only with evidence of that case. A run without a case is refused
    in a folder a run of a case wrote other evidence into. A server without case grants refuses nothing here.
    """
    if not output_dir or not os.environ.get(CASE_ACCESS_ENV):
        return
    folders = _FolderEvidence(store, workspace)
    for run_id, evidence in folders.other_writers(output_dir, root).items():
        try:
            owner = folders.case_of(run_id, evidence)
        except (OSError, CaseDatabaseError, sqlite3.Error) as exc:
            raise HTTPException(status_code=409, detail=f"출력 폴더에 쓴 다른 처리 작업({run_id})의 사건을 확인할 수 없습니다: {exc}") from exc
        if owner != case_id:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"출력 폴더에 다른 증거의 처리 작업({run_id})이 이미 썼습니다: {output_dir}. "
                    + ("그 증거는 이 사건의 증거가 아닙니다. " if case_id is not None else "그 처리 작업은 사건에 연결되어 있습니다. ")
                    + "결과가 섞이면 사건별 권한으로 열 수 없으므로 시작하지 않습니다. 다른 출력 폴더를 지정하세요"
                ),
            )


def _snapshot_binds_run(snapshot: dict[str, object], store: RunJobStore, folders: _FolderEvidence | None = None) -> bool:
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
    if output is None or not actual_root:
        return False
    folders = folders or _FolderEvidence(store)
    return (
        folders.same(expected_output, output)
        and folders.same(expected_root, actual_root)
        and folders.same(evidence_path, actual_root)
        and not folders.holds_other_case(output, actual_root, snapshot.get("case_id"))
    )


def _visible_runs(workspace: CaseWorkspace, store: RunJobStore, cases: frozenset[str]) -> frozenset[str]:
    if not cases:
        return frozenset()
    folders = _FolderEvidence(store, workspace)
    try:
        return frozenset(
            str(snapshot["run_id"]) for snapshot in workspace.intake.snapshots_for_cases(cases)
            if _snapshot_binds_run(snapshot, store, folders)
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
        if method == "GET" and route in {"/api/whoami", "/api/health", "/api/case-report/templates"}:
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
                or not _snapshot_binds_run(snapshot, store, _FolderEvidence(store, workspace))
            ):
                raise _deny()
        except (OSError, CaseDatabaseError, sqlite3.Error):
            raise _deny() from None

    return authorize
