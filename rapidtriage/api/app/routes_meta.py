"""Health, diagnostics, and environment metadata API routes."""

from __future__ import annotations

import datetime as dt
import io
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response

from ...core.browse import BrowseError, browse_directory, foreign_path_message
from ...core.collect_plan import (
    CollectPlanError,
    build_collect_plan,
    supported_collect_profiles,
)
from ...core.commercial_readiness import (
    CommercialReadinessError,
    build_commercial_readiness_report,
)
from ...core.crash import (
    export_crash_report_bundle,
    list_crash_reports,
    read_crash_report,
)
from ...core.doctor import WARN, DoctorCheck, run_doctor
from ...core.enterprise import build_enterprise_policy
from ...core.evidence import identify_evidence, supported_evidence_formats
from ...core.jobs import RunJobStore, job_progress_view
from ...core.keyword_packs import (
    keyword_pack_library_assessment,
    list_keyword_packs,
)
from ...core.question_packs import QuestionPackError, question_pack_catalog
from ...core.support_bundle import (
    PrivateValues,
    RunDiagnostics,
    case_private_names,
    write_support_bundle,
)
from ...core.visible_capabilities import build_visible_capability_response
from .analyses import browse_server_roots
from .case_workspace import CaseWorkspace, checked_local_path
from .evidence_response import EvidencePath
from .helpers import get_job
from .models import (
    CollectPlanRequest,
    EvidenceIdentifyRequest,
)
from .runops import (
    build_commercial_readiness_api_payload,
)
from .viewer_core import (
    INTERNAL_VALIDATION_PACKAGE_NAMES,
    build_workbench_large_result_evidence,
    build_workbench_smoke_contract,
    resolve_commercial_readiness_validation_package,
)


def commercial_readiness_payload(
    *,
    next_gate: str,
    limit: int,
    validation_package: str | None,
    mac_first_evidence: str | None,
    include_internal_validation: bool,
) -> dict[str, object]:
    """Readiness report built from the named validation evidence."""
    try:
        if validation_package and validation_package.strip() not in INTERNAL_VALIDATION_PACKAGE_NAMES:
            validation_package = checked_local_path(
                validation_package, label="검증 패키지", confine_to_analysis_roots=True
            )
        validation_package_path = resolve_commercial_readiness_validation_package(
            validation_package,
            include_internal_validation=include_internal_validation,
        )
        mac_first_evidence_paths = (
            [Path(checked_local_path(mac_first_evidence, label="Mac 우선 증거", confine_to_analysis_roots=True)).resolve()]
            if mac_first_evidence
            else []
        )
        report = build_commercial_readiness_report(
            validation_package_path=validation_package_path,
            mac_first_evidence_paths=mac_first_evidence_paths,
            uplift_targets=limit,
            uplift_batch_size=5,
        )
    except CommercialReadinessError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return build_commercial_readiness_api_payload(
        report,
        next_gate=next_gate,
        limit=limit,
        validation_package_path=validation_package_path,
        include_internal_validation=include_internal_validation,
    )


def _run_list_checks(store: RunJobStore | None) -> list[DoctorCheck]:
    """A doctor warning per problem found in the saved run list."""
    return [
        DoctorCheck(name="run-list", category="storage", status=WARN, summary=notice, details={})
        for notice in (store.state_notices if store is not None else ())
    ]


def _register_support_bundle(router: APIRouter, store: RunJobStore, workspace: CaseWorkspace) -> None:
    @router.get("/api/support-bundle", response_class=Response)
    def support_bundle(
        run_id: str | None = Query(default=None, max_length=128, description="상태와 건수를 함께 넣을 처리 작업"),
    ) -> Response:
        """진단용 ZIP: 버전, 로그 끝부분, 오류 보고서, 처리 작업의 계획·상태·건수 (경로·이름·토큰은 지움)."""
        run = None
        if run_id is not None:
            job = get_job(store, run_id)
            run = RunDiagnostics(job=job.to_dict(), progress=job_progress_view(job), summary=job.summary)
        private = PrivateValues(names=case_private_names(workspace.path()))
        for saved in store.list():
            private.add_run(saved.request.root, saved.request.output_dir, saved.owner)
        output = io.BytesIO()
        write_support_bundle(output, private=private, run=run)
        name = f"rapidtriage-support-{dt.datetime.now(dt.timezone.utc).astimezone().strftime('%Y%m%d-%H%M%S')}.zip"
        return Response(
            output.getvalue(),
            media_type="application/zip",
            headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"},
        )


def _register_status_routes(router: APIRouter, store: RunJobStore | None) -> None:
    """Health, workbench contracts, readiness, doctor and crash reports."""

    @router.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}


    @router.get("/api/workbench/smoke-contract")
    def workbench_smoke_contract() -> dict[str, object]:
        return build_workbench_smoke_contract()


    @router.get("/api/workbench/large-result-evidence")
    def workbench_large_result_evidence(record_count: int = Query(100_000, ge=1, le=10_000_000)) -> dict[str, object]:
        return build_workbench_large_result_evidence(record_count=record_count)


    @router.get("/api/commercial-readiness")
    def commercial_readiness(
        next_gate: str = Query("commercial_grade", min_length=1, max_length=64),
        limit: int = Query(8, ge=1, le=50),
        validation_package: str | None = Query(default=None, max_length=4096),
        mac_first_evidence: str | None = Query(default=None, max_length=4096),
        include_internal_validation: bool = Query(False),
    ) -> dict[str, object]:
        return commercial_readiness_payload(
            next_gate=next_gate,
            limit=limit,
            validation_package=validation_package,
            mac_first_evidence=mac_first_evidence,
            include_internal_validation=include_internal_validation,
        )


    @router.get("/api/doctor")
    def doctor() -> dict[str, object]:
        return run_doctor(include_port_check=False, extra_checks=_run_list_checks(store))


    @router.get("/api/crash-reports")
    def crash_reports(limit: int = Query(50, ge=1, le=500)) -> dict[str, object]:
        return list_crash_reports(limit=limit)


    @router.get("/api/crash-reports/{crash_id}")
    def crash_report_detail(crash_id: str) -> dict[str, object]:
        try:
            return read_crash_report(crash_id)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc


    @router.post("/api/crash-reports/{crash_id}/export")
    def crash_report_export(crash_id: str) -> dict[str, object]:
        try:
            return export_crash_report_bundle(crash_id)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc


def _register_evidence_routes(router: APIRouter, store: RunJobStore | None) -> None:
    """Policy, evidence formats, folder browsing and evidence identification."""

    @router.get("/api/enterprise/policy")
    def enterprise_policy() -> dict[str, object]:
        return build_enterprise_policy()


    @router.get("/api/evidence/formats")
    def evidence_formats() -> dict[str, object]:
        return {"formats": supported_evidence_formats()}


    @router.get("/api/browse")
    def browse_filesystem(
        path: Annotated[EvidencePath | None, Query(max_length=4096)] = None,
        show_hidden: bool = Query(False),
        scope: str | None = Query(
            default=None,
            max_length=32,
            description="analysis-input | analysis-output: 분석 대화상자용 — run_id 처리 작업의 허용 입력/출력 루트 안만 나열 (없으면 서버 허용 루트 안만, 루트 설정이 없으면 전체 파일 시스템)",
        ),
        run_id: str | None = Query(default=None, max_length=128),
    ) -> dict[str, object]:
        if scope:
            if store is None:
                raise HTTPException(status_code=400, detail="이 서버에서는 분석 찾아보기를 쓸 수 없습니다")
            from .analyses import browse_analysis_scope

            return browse_analysis_scope(store, run_id=run_id, scope_name=scope.strip(), path=path, show_hidden=show_hidden)
        # With server roots set (always under --remote) only inside them: no home, no drive list (R2).
        confined = browse_server_roots(path, show_hidden=show_hidden)
        if confined is not None:
            return confined
        try:
            return browse_directory(path, show_hidden=show_hidden)
        except BrowseError as exc:
            raise HTTPException(status_code=400, detail=str(exc))


    @router.post("/api/evidence/identify")
    def identify_evidence_path(request: EvidenceIdentifyRequest) -> dict[str, object]:
        foreign = foreign_path_message(request.path)
        if foreign:
            raise HTTPException(status_code=400, detail=foreign)
        try:
            result = identify_evidence(Path(checked_local_path(request.path, label="증거", confine_to_analysis_roots=True)))
            return {
                "command": "evidence.identify",
                "result": result.to_dict(),
                "formats": supported_evidence_formats(),
            }
        except OSError as exc:
            raise HTTPException(status_code=400, detail=str(exc))


def _register_catalog_routes(router: APIRouter) -> None:
    """Collection profiles and plans, keyword and question packs, capabilities."""

    @router.get("/api/collect/profiles")
    def collect_profiles() -> dict[str, object]:
        return {"profiles": list(supported_collect_profiles())}


    @router.get("/api/keyword-packs")
    def keyword_packs() -> dict[str, object]:
        return {
            "command": "keyword-packs",
            "packs": list_keyword_packs(),
            "keyword_pack_library_assessment": keyword_pack_library_assessment(),
        }


    @router.get("/api/question-packs")
    def question_packs() -> dict[str, object]:
        """수사관 질문 → 검색 조건 카탈로그 (내장 + 사용자 파일)."""
        try:
            return {"command": "question-packs", **question_pack_catalog()}
        except QuestionPackError as exc:
            raise HTTPException(status_code=400, detail=str(exc))


    @router.post("/api/collect/plan")
    def collect_plan(request: CollectPlanRequest) -> dict[str, object]:
        try:
            return build_collect_plan(
                Path(checked_local_path(request.root, label="수집 계획 루트", confine_to_analysis_roots=True)).resolve(),
                profile=request.profile,
                input_kind=request.input_kind,
            )
        except (CollectPlanError, OSError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))


    @router.get("/api/forensic-capabilities")
    def get_forensic_capabilities() -> dict[str, object]:
        return build_visible_capability_response()


def build_meta_router(store: RunJobStore | None = None, case_workspace: CaseWorkspace | None = None) -> APIRouter:
    router = APIRouter()
    _register_status_routes(router, store)
    if store is not None and case_workspace is not None:
        _register_support_bundle(router, store, case_workspace)
    _register_evidence_routes(router, store)
    _register_catalog_routes(router)
    return router
