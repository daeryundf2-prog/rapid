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
        requested = {item.strip() for item in (run_ids or "").split(",") if item.strip()}
        if run_ids is not None and not requested:
            raise HTTPException(status_code=422, detail="run_ids 값이 비어 있습니다. 모든 처리 작업을 비교하려면 run_ids를 빼세요.")
        entries: list[dict[str, object]] = []
        for job in store.list():
            if requested and job.run_id not in requested:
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
