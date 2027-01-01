"""A case that leaves this PC as one file, or comes in from another: the checks, and the one job that writes or reads the file."""

from __future__ import annotations

import logging
import shutil
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path

from fastapi import HTTPException

from ...core.case_db.base import CaseDatabaseError
from ...core.case_package import (
    SUFFIX,
    ExportPlan,
    PackageError,
    PackageStopped,
    inspect_package,
    plan_export,
    received_run_folders,
    unpack_package,
    write_package,
)
from ...core.case_package.contents import remove_folder
from ...core.case_package.send import FAT32_LIMIT, ImageToSend, RunToSend
from ...core.e01.segments import discover_e01_segments
from ...core.evidence.raw_and_iso import discover_raw_parts_for_guidance
from ...core.evidence_state import drive_file_system
from ...core.jobs import ACTIVE_JOB_STATUSES, RunJobStore
from ...core.jobs.output_dirs import default_output_parent
from ...core.jobs.steps import now_iso
from ...core.local_paths import path_within
from .case_workspace import (
    CaseWorkspace,
    build_processing_snapshot,
    checked_local_path,
    checked_output_path,
    evidence_slug,
)
from .routes_case_db.database import review_counts

_LOG = logging.getLogger(__name__)
_SPARE_BYTES = 1024**3
_REPORT_EVERY_SECONDS = 0.3
_ESTIMATE_AFTER_SECONDS = 10.0


class CaseMoves:
    """One case file at a time is written or taken in; its state stays until the next one starts."""

    def __init__(self, store: RunJobStore, workspace: CaseWorkspace) -> None:
        self._store, self._workspace = store, workspace
        self._lock = threading.Lock()
        self._cancelled = threading.Event()
        self._state: dict[str, object] = {"status": "idle"}

    def state(self) -> dict[str, object]:
        with self._lock:
            return dict(self._state)

    def cancel(self) -> None:
        self._cancelled.set()

    def _start(self, kind: str, work: Callable[[Callable[[str, int, int], None], threading.Event], dict[str, object]]) -> dict[str, object]:
        with self._lock:
            if self._state["status"] == "running":
                raise HTTPException(status_code=409, detail="다른 사건 파일을 다루는 중입니다. 끝난 뒤 다시 하세요")
            self._cancelled = threading.Event()
            self._state = {"id": uuid.uuid4().hex[:12], "kind": kind, "status": "running", "phase": "준비", "done_bytes": 0, "total_bytes": 0, "started_at": now_iso()}
            cancelled, told = self._cancelled, 0.0
            phase_since, phase_from = time.monotonic(), 0

        def progress(phase: str, done: int, total: int) -> None:
            nonlocal told, phase_since, phase_from
            now = time.monotonic()
            if phase != self._state["phase"]:
                phase_since, phase_from = now, done
            if now - told >= _REPORT_EVERY_SECONDS or phase != self._state["phase"]:
                told = now
                took, moved = now - phase_since, done - phase_from
                left = round(took * (total - done) / moved) if took >= _ESTIMATE_AFTER_SECONDS and moved > 0 else None
                with self._lock:
                    self._state.update(phase=phase, done_bytes=done, total_bytes=total, remaining_seconds=left)

        def run() -> None:
            ended: dict[str, object]
            try:
                ended = {"status": "completed", "result": work(progress, cancelled)}
            except PackageStopped:
                ended = {"status": "cancelled"}
            except (PackageError, CaseDatabaseError) as exc:
                ended = {"status": "failed", "error": str(exc)}
            except HTTPException as exc:
                ended = {"status": "failed", "error": str(exc.detail)}
            except Exception as exc:
                ended = {"status": "failed", "error": f"끝내지 못했습니다: {getattr(exc, 'strerror', None) or type(exc).__name__}"}
                _LOG.warning("case file: %s", type(exc).__name__)
            with self._lock:
                self._state.update(ended, completed_at=now_iso())

        threading.Thread(target=run, name="rapidtriage-case-file", daemon=True).start()
        return self.state()

    def plan(self, case_id: str, *, extracted: bool, images: bool) -> ExportPlan:
        rows = self._workspace.intake.case_rows(case_id)
        runs: list[RunToSend] = []
        missing: list[dict[str, str]] = []
        for link in rows["runs"]:  # type: ignore[attr-defined]
            run_id = str(link["run_id"])
            try:
                job = self._store.get(run_id)
            except KeyError:
                missing.append({"name": f"처리 작업 {run_id}", "reason": "목록에서 지워진 처리 작업"})
                continue
            if job.status in ACTIVE_JOB_STATUSES:
                raise HTTPException(status_code=409, detail="처리 중인 작업이 있습니다. 끝난 뒤 내보내세요")
            folder = job.output_dir()
            if job.summary is None or folder is None or not folder.is_dir():
                missing.append({"name": f"처리 작업 {run_id}", "reason": "끝나지 않았거나 결과 폴더가 없는 처리 작업"})
                continue
            runs.append(RunToSend(run_id, folder, str(link["evidence_citation_id"])))
        chosen = [image for item in rows["evidence"] if images and (image := self._image(item, runs)) is not None]  # type: ignore[attr-defined]
        plan = plan_export(rows, runs, chosen, extracted=extracted)
        plan.left_out[:0] = missing
        return plan

    def _image(self, item: Mapping[str, object], runs: list[RunToSend]) -> ImageToSend | None:
        path = Path(str(item["original_path"] or ""))
        if item["source_type"] not in ("e01", "raw") or not item["original_path"] or not path.is_file():
            return None
        parts = discover_e01_segments(path) if item["source_type"] == "e01" else discover_raw_parts_for_guidance(path)
        recorded: dict[str, object] = {}
        for run in runs:
            if run.evidence == item["citation_id"]:
                source = (self._store.get(run.run_id).summary or {}).get("source")
                found = source.get("source_integrity") if isinstance(source, Mapping) else None
                rows = found if isinstance(found, list) else [found]
                recorded = next((dict(row) for row in rows if isinstance(row, Mapping) and Path(str(row.get("path"))).name == path.name), recorded)
        return ImageToSend(str(item["citation_id"]), tuple(map(Path, parts)) or (path,), recorded)

    def described(self, case_id: str, *, extracted: bool, images: bool) -> dict[str, object]:
        plan = self.plan(case_id, extracted=extracted, images=images)
        rows = plan.case
        kinds = [str(item["source_type"]) for item in rows["evidence"]]  # type: ignore[attr-defined]
        number = str(rows["case"]["case_number"])  # type: ignore[index]
        return {
            "size_bytes": plan.size, "file_count": len(plan.members) + len(plan.databases) + 2, "runs": len(plan.runs), "images": len(plan.images),
            "extracted_bytes": plan.extracted_bytes, "left_out": plan.left_out[:200], "left_out_count": len(plan.left_out),
            "folder_evidence": sum(kind not in ("e01", "raw") for kind in kinds), "notes": len(rows["notes"]),  # type: ignore[arg-type]
            "folder_report_items": self._folder_report_items(rows, plan),
            "suggested_path": str(default_output_parent(Path("/")) / f"{evidence_slug(number)}{SUFFIX}"),
        }  # fmt: skip

    def _folder_report_items(self, rows: Mapping[str, object], plan: ExportPlan) -> int:
        """How many marked items of folder evidence no report on the other PC can hold, because their files stay here."""
        folders = {item["citation_id"] for item in rows["evidence"] if item["source_type"] not in ("e01", "raw")}  # type: ignore[attr-defined]
        return sum(int(str(review_counts(self._store, run.run_id)["report_candidates"])) for run in plan.runs if run.evidence in folders)

    def export(self, case_id: str, *, path: str, extracted: bool, images: bool, actor: str) -> dict[str, object]:
        destination = Path(checked_output_path(path, label="사건 파일"))
        if destination.suffix.lower() != SUFFIX:
            destination = destination.with_name(destination.name + SUFFIX)
        plan = self.plan(case_id, extracted=extracted, images=images)
        self._check_destination(destination, plan)
        created = now_iso()

        def work(progress: Callable[[str, int, int], None], cancelled: threading.Event) -> dict[str, object]:
            result = write_package(plan, destination, actor=actor, created_at=created, progress=progress, cancelled=cancelled)
            self._workspace.intake.record(case_id, "case.exported", actor=actor, params={
                "path": result["path"], "sha256": result["sha256"], "size_bytes": result["size"], "extracted_files": extracted,
                "images": len(plan.images), "runs": [run.run_id for run in plan.runs], "left_out": len(plan.left_out),
            })  # fmt: skip
            return result

        return self._start("export", work)

    def _check_destination(self, destination: Path, plan: ExportPlan) -> None:
        folder = destination.parent
        if not folder.is_dir():
            raise HTTPException(status_code=422, detail=f"폴더가 없습니다: {folder}")
        if destination.exists():
            raise HTTPException(status_code=409, detail=f"같은 이름의 파일이 이미 있습니다: {destination.name}")
        for item in plan.case["evidence"]:  # type: ignore[attr-defined]
            place = str(item["original_path"] or "")
            if place and path_within(str(folder), place if Path(place).is_dir() else str(Path(place).parent)):
                raise HTTPException(status_code=422, detail="증거가 있는 폴더에는 저장하지 않습니다. 다른 폴더를 고르세요")
        for job in self._store.list():
            output = job.output_dir()
            if output is not None and path_within(str(folder), str(output)):
                raise HTTPException(status_code=422, detail="처리 결과 폴더 안에는 저장하지 않습니다. 다른 폴더를 고르세요")
        needed = plan.size + sum(member.size for member in plan.databases) + _SPARE_BYTES
        if shutil.disk_usage(folder).free < needed:
            raise HTTPException(status_code=422, detail=f"빈 공간이 모자랍니다. {needed / 1024**3:.1f} GB가 있어야 합니다")
        if drive_file_system(folder).upper() in ("FAT", "FAT32") and plan.size > FAT32_LIMIT:
            raise HTTPException(status_code=422, detail="이 드라이브(FAT32)에는 4 GB가 넘는 파일을 둘 수 없습니다. NTFS나 exFAT 드라이브를 고르세요")

    @staticmethod
    def _source(path: str) -> Path:
        found = Path(checked_local_path(path, label="사건 파일"))
        if not found.is_file():
            raise HTTPException(status_code=422, detail=f"파일이 없습니다: {found}")
        return found

    def inspect(self, path: str) -> dict[str, object]:
        source = self._source(path)
        try:
            found = inspect_package(source)
        except PackageError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        parent = default_output_parent(source)
        parent.mkdir(parents=True, exist_ok=True)
        numbers = {str(case["case_number"]).lower() for case in self._workspace.intake.list_cases()}
        return {**found, "folder": str(parent), "free_bytes": shutil.disk_usage(parent).free, "same_number": str(found["case_number"]).lower() in numbers}

    def receive(self, *, path: str, folder: str, expected_sha256: str, actor: str) -> dict[str, object]:
        source = self._source(path)
        parent = Path(checked_output_path(folder, label="저장할 폴더")) if folder else default_output_parent(source)
        if not parent.is_dir():
            raise HTTPException(status_code=422, detail=f"폴더가 없습니다: {parent}")

        def work(progress: Callable[[str, int, int], None], cancelled: threading.Event) -> dict[str, object]:
            target = parent / f"rapidtriage-received-{uuid.uuid4().hex[:12]}"
            package, rows, digest = unpack_package(source, target, expected_sha256=expected_sha256, progress=progress, cancelled=cancelled)
            jobs: list[str] = []
            case_id = f"case-{uuid.uuid4().hex[:12]}"
            try:
                runs = received_run_folders(package, target, digest)
                progress("사건 등록", 1, 1)
                case, named = self._workspace.intake.receive_case(case_id=case_id, rows=rows, case_root=str(target), actor=actor, received={
                    "case_file": source.name, "case_file_sha256": digest, "written_by": str(package.manifest.get("actor") or "")[:200],
                    "written_at": str(package.manifest.get("created_at") or "")[:40], "version": str(package.manifest.get("version") or "")[:40],
                })  # fmt: skip
                self._take_images(package.manifest, target, case_id, named, actor)
                for place, there, evidence in runs:
                    job = self._store.import_completed_run(place, owner=actor or None)
                    jobs.append(job.run_id)
                    self._link(case, job.run_id, named.get(evidence), there, actor)
            except BaseException:
                self._undo(case_id, jobs, target, actor)
                raise
            return {"case_id": case_id, "case_number": case["case_number"], "name": case["name"], "sha256": digest, "runs": len(jobs), "run_ids": jobs, "folder": str(target),
                    "extracted_files": package.manifest.get("extracted_files") is True, "images": len(package.manifest.get("images") or ())}  # type: ignore[arg-type]

        return self._start("import", work)

    def _link(self, case: dict[str, object], run_id: str, citation_id: str | None, there: str, actor: str) -> None:
        case_id = str(case["case_id"])
        listed = {str(item["citation_id"]): item for item in self._workspace.intake.list_evidence(case_id)}
        evidence = listed.get(str(citation_id)) or next(iter(listed.values()), None)
        if evidence is None:
            raise PackageError("증거가 하나도 적혀 있지 않은 사건 파일입니다")
        job = self._store.get(run_id)
        snapshot = build_processing_snapshot(run_request=job.request, case=case, evidence=evidence, origin="case-file", summary=job.summary)
        self._workspace.intake.save_snapshot(
            run_id=run_id, case_id=case_id, evidence_citation_id=str(evidence["citation_id"]), snapshot=snapshot, actor=actor, action="run.received",
            audit_params={"run_id_there": there[:64]},
        )

    def _take_images(self, manifest: Mapping[str, object], target: Path, case_id: str, named: Mapping[str, str], actor: str) -> None:
        images = manifest.get("images")
        for image in images if isinstance(images, list) else []:
            parts = str(image.get("path") or "").split("/") if isinstance(image, Mapping) else []
            place = target.joinpath(*parts)
            citation_id = named.get(str(image.get("evidence") or "")) if parts else None
            # WHY: evidence: only a file that was unpacked just now below this folder is named as the place of the evidence.
            if len(parts) == 3 and parts[0] == "images" and ".." not in parts and citation_id and place.is_file():
                self._workspace.intake.locate_evidence(case_id, citation_id, path=str(place), actor=actor)

    def _undo(self, case_id: str, jobs: list[str], target: Path, actor: str) -> None:
        for run_id in jobs:
            self._store.remove(run_id, actor=actor or None)
        try:
            self._workspace.intake.remove_case(case_id, actor=actor)
        except CaseDatabaseError:
            pass
        remove_folder(target)
