"""Cross-device IOC correlation routes (R4-2)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Query

from ...core.cross_device import build_cross_device_ioc_package
from ...core.jobs import RunJobStore


def build_ioc_router(store: RunJobStore) -> APIRouter:
    router = APIRouter()

    @router.get("/api/ioc/cross-device")
    def cross_device_ioc(
        run_ids: str | None = Query(default=None, description="Comma-separated run ids; default all runs"),
        min_runs: int = Query(default=2, ge=1, le=50),
        max_shared: int = Query(default=500, ge=1, le=5000),
    ) -> dict[str, Any]:
        jobs = store.list()
        requested = None if run_ids is None else {item.strip() for item in run_ids.split(",") if item.strip()}
        if requested is not None:
            unknown = sorted(requested - {job.run_id for job in jobs})
            if unknown or not requested:
                raise HTTPException(
                    status_code=422,
                    detail=f"비교할 처리 작업을 찾을 수 없습니다: {', '.join(unknown) or '(빈 값)'}. "
                    "처리 ID를 확인하거나, 모두 비교하려면 run_ids를 빼세요",
                )
        entries: list[dict[str, object]] = []
        for job in jobs:
            if requested is not None and job.run_id not in requested:
                continue
            label = getattr(job.request, "root", "") or job.run_id
            indicators: object = None
            # WHY: a cut, non-UTF-8 or misplaced evidence output is "unreadable"; the other runs are still compared.
            status = "unreadable"
            try:
                payload = store.read_output(job.run_id, "indicators")
                indicators = payload.get("indicators") if isinstance(payload, dict) else None
            except (KeyError, RuntimeError, FileNotFoundError):
                status = "missing"
            except (OSError, ValueError):
                pass
            if isinstance(indicators, list):
                status = "read"
            entries.append(
                {
                    "run_id": job.run_id,
                    "label": str(label),
                    "root": str(label),
                    "indicators": indicators if status == "read" else [],
                    "indicators_status": status,
                }
            )
        return build_cross_device_ioc_package(
            entries,
            min_runs=min_runs,
            max_shared=max_shared,
        )

    return router
