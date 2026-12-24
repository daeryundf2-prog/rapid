"""Cross-device IOC correlation routes (R4-2)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Query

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
        entries: list[dict[str, object]] = []
        unread: dict[str, str] = {}
        for job in store.list():
            if requested and job.run_id not in requested:
                continue
            label = getattr(job.request, "root", "") or job.run_id
            indicators: object = None
            try:
                payload = store.read_output(job.run_id, "indicators")
                indicators = payload.get("indicators") if isinstance(payload, dict) else None
                reason = "" if isinstance(indicators, list) else "지표 결과 파일에 지표 목록이 없습니다"
            except KeyError:
                reason = "이 처리 작업에는 지표 결과가 없습니다"
            except (RuntimeError, OSError, ValueError) as exc:
                reason = f"지표 결과를 읽을 수 없습니다: {exc}"
            if reason:
                unread[job.run_id] = reason
            entries.append(
                {
                    "run_id": job.run_id,
                    "label": str(label),
                    "root": str(label),
                    "indicators": indicators if isinstance(indicators, list) else [],
                }
            )
        package: dict[str, Any] = build_cross_device_ioc_package(
            entries,
            min_runs=min_runs,
            max_shared=max_shared,
        )
        # WHY: a run whose indicators were not read shares nothing here because it was not compared, which is not
        # evidence that its device lacks them.
        for device in package["devices"]:
            device["unread_reason"] = unread.get(device["run_id"])
        package["summary"]["unread_run_count"] = len(unread)
        return package

    return router
