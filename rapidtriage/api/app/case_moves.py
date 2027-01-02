"""A case that leaves this PC as one file, or comes in from another: the checks, and the one job that writes or reads the file."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path

from fastapi import HTTPException

from ...core.audit import compute_sha256, write_text_atomic
from ...core.case_db.base import CaseDatabaseError
from ...core.case_db.intake import ImageOfCase, RunOfCase
from ...core.case_package import (
    SUFFIX,
    ExportPlan,
    Package,
    PackageError,
    PackageStopped,
    container_sha256,
    image_notes,
    inspect_package,
    plan_export,
    received_images,
    received_runs,
    recorded_parts,
    stale_hash,
    unpack_package,
    write_package,
)
from ...core.case_package.contents import left_out, os_problem, remove_folder
from ...core.case_package.receive import ReceivedImage
from ...core.case_package.send import (
    FAT32_LIMIT,
    ImageToSend,
    RunToSend,
)
from ...core.e01.segments import discover_e01_segments
from ...core.evidence.raw_and_iso import discover_raw_parts_for_guidance
from ...core.evidence_state import drive_file_system
from ...core.jobs import ACTIVE_JOB_STATUSES, RunControlConflict, RunJob, RunJobStore
from ...core.jobs.output_dirs import default_output_parent
from ...core.jobs.statuses import SUPERSEDED_GONE_MESSAGE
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
_JOURNAL_NAME = "rapidtriage-case-file.json"
"""Beside the list of cases while a case file is written or taken in: the folder that is made for it."""
_MADE = re.compile(r"\.rapidcase-[0-9a-f]{12}|rapidtriage-received-[0-9a-f]{12}")
_IMAGES = ("e01", "raw")


def _kept_of_snapshot(there: Mapping[str, object]) -> dict[str, object]:
    """What the options of a run say on every PC, from those of the other PC.

    WHY: evidence: a run that was linked by force read another input than the evidence that it stands under, so the hash of that
    evidence must not be shown as its own here either."""

    def plain(value: object) -> bool:
        return isinstance(value, str) or isinstance(value, list) and all(isinstance(item, str) for item in value)

    kept: dict[str, object] = {"recorded_there": dict(there)}
    if isinstance(there.get("captured_at"), str):
        kept["captured_at"] = there["captured_at"]
    if isinstance(profile := there.get("profile"), Mapping):
        kept["profile"] = {str(key): value for key, value in profile.items() if plain(value)}
    if (forced := there.get("forced_link")) is not None:
        found = forced if isinstance(forced, Mapping) else {}
        kept["forced_link"] = {key: str(found.get(key) or "") for key in ("reason", "run_root", "evidence_path")}
    return kept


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

    def _start(self, kind: str, work: Callable[[Callable[[str, int, int], None], threading.Event], dict[str, object]], *, after_a_stop: bool = False) -> dict[str, object]:
        with self._lock:
            if self._state["status"] == "running":
                raise HTTPException(status_code=409, detail="다른 사건 파일을 다루는 중입니다. 끝난 뒤 다시 하세요")
            self._cancelled = threading.Event()
            self._state = {"id": uuid.uuid4().hex[:12], "kind": kind, "status": "running", "phase": "준비", "done_bytes": 0, "total_bytes": 0, "started_at": now_iso(), "after_a_stop": after_a_stop}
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
                ended = {"status": "failed", "error": f"끝내지 못했습니다: {os_problem(exc)}"}
                _LOG.warning("case file: %s", type(exc).__name__)
            with self._lock:
                self._state.update(ended, completed_at=now_iso())

        threading.Thread(target=run, name="rapidtriage-case-file", daemon=True).start()
        return self.state()

    def _journal(self) -> Path:
        return self._workspace.path().with_name(_JOURNAL_NAME)

    def _note_folder(self, kind: str, folder: Path, leaving: Mapping[str, object] | None = None) -> None:
        """``leaving``: the audit entry of a complete case file that gets its name next."""
        write_text_atomic(self._journal(), json.dumps({"kind": kind, "folder": str(folder), "leaving": leaving}), owner_only=True)

    def _forget_folder(self) -> None:
        """A folder that could not be removed is named to the examiner; the journal is for a stop that nobody saw."""
        try:
            self._journal().unlink(missing_ok=True)
        except OSError as exc:
            # WHY: evidence: the next start finds the case or the case file complete, and removes the journal then.
            _LOG.warning("the note of a case file stays: %s", os_problem(exc))

    def clear_up_after_a_stop(self) -> None:
        """Remove what an export or import left behind when the program or the PC stopped in the middle of it.

        WHY: evidence: that folder holds files of the evidence, and nobody would know of it. A case is added in one step, so either it is
        there with everything or not at all."""
        if self._store.state_path is None:
            return
        journal = self._journal()
        try:
            noted = json.loads(journal.read_bytes())
            kind, folder, leaving = str(noted["kind"]), Path(noted["folder"]), noted.get("leaving")
        except FileNotFoundError:
            return
        except (OSError, ValueError, TypeError, KeyError):
            journal.unlink(missing_ok=True)
            return
        if not _MADE.fullmatch(folder.name) or kind == "import" and self._workspace.intake.case_in_folder(str(folder)):
            journal.unlink(missing_ok=True)
            return

        def work(progress: Callable[[str, int, int], None], _cancelled: threading.Event) -> dict[str, object]:
            progress("지난번에 멈춘 사건 파일 정리", 0, 1)
            for job in self._store.list():
                output = job.output_dir()
                if kind == "import" and output is not None and path_within(str(output), str(folder)):
                    self._store.remove(job.run_id)
            finished = self._record_finished(leaving) if kind == "export" and isinstance(leaving, Mapping) else ""
            there = folder.parent.is_dir()
            if there:
                remove_folder(folder)
            journal.unlink(missing_ok=True)
            what = "내보내기" if kind == "export" else "가져오기"
            left = "만들던 폴더는 지웠습니다" if there else f"만들던 폴더가 있는 드라이브가 없어 지우지 못했습니다. 직접 지우세요: {folder}"
            if finished:
                raise PackageError(f"지난번 사건 파일 내보내기는 프로그램이 꺼지기 직전에 끝났습니다. {finished}. {left}")
            raise PackageError(f"지난번에 프로그램이 꺼져서 사건 파일 {what}가 끝나지 않았습니다. {left}. 다시 하세요")

        self._start(kind, work, after_a_stop=True)

    def _record_finished(self, leaving: Mapping[str, object]) -> str:
        """Enter a case file into the audit that got its name just before the stop, and describe it; empty when there is none."""
        case_id, params = str(leaving["case_id"]), leaving["params"]
        assert isinstance(params, Mapping)
        made, sha256 = Path(str(params["path"])), str(params["sha256"])
        if not made.is_file() or made.stat().st_size != params["size_bytes"] or compute_sha256(made) != sha256:
            return ""
        if not self._workspace.intake.export_recorded(case_id, sha256):
            self._workspace.intake.record(case_id, "case.exported", actor=str(leaving["actor"]), params={**params, "recorded_after_a_stop": True})
        return f"파일: {made}, SHA-256: {sha256}"

    def plan(self, case_id: str, *, extracted: bool, images: bool) -> ExportPlan:
        rows = self._workspace.intake.case_rows(case_id)
        missing: list[dict[str, str]] = []
        sharing: dict[str, list[tuple[RunJob, str]]] = {}
        for link in rows["runs"]:  # type: ignore[attr-defined]
            run_id = str(link["run_id"])
            try:
                job = self._store.get(run_id)
            except KeyError:
                missing.append(left_out(f"처리 작업 {run_id}", "목록에서 지워진 처리 작업"))
                continue
            if job.status in ACTIVE_JOB_STATUSES:
                raise HTTPException(status_code=409, detail="처리 중인 작업이 있습니다. 끝난 뒤 내보내세요")
            folder = job.output_dir()
            if job.summary is None or folder is None or not folder.is_dir():
                missing.append(left_out(f"처리 작업 {run_id}", "끝나지 않았거나 결과 폴더가 없는 처리 작업"))
                continue
            sharing.setdefault(os.path.normcase(os.path.realpath(folder)), []).append((job, str(link["evidence_citation_id"])))
        runs: list[RunToSend] = []
        for jobs in sharing.values():
            # WHY: evidence: a run that goes on from another one writes into the folder of that one, and both share one database of
            # verdicts. Sent twice, a verdict that is given on one of them would be missing on the other.
            current = []
            for job, citation in jobs:
                try:
                    self._store.get_for_outputs(job.run_id)
                except (KeyError, RunControlConflict):
                    continue
                current.append((job, citation))
            if not current:
                listed = {run.run_id for run in self._store.list()}
                missing += [
                    left_out(
                        f"처리 작업 {job.run_id}",
                        f"다른 처리 작업 {job.superseded_by}이 결과 폴더를 이어받아 담지 않음" if job.superseded_by in listed else SUPERSEDED_GONE_MESSAGE,
                    )
                    for job, _ in jobs
                ]
                continue
            last, evidence = max(current, key=lambda item: item[0].created_at)
            earlier = [job for job, _evidence in jobs if job is not last]
            folder = last.output_dir()
            assert folder is not None
            runs.append(RunToSend(last.run_id, folder, evidence, tuple(
                {"run_id": job.run_id, "status": job.status, "started_at": job.started_at, "completed_at": job.completed_at} for job in earlier
            )))  # fmt: skip
            missing += [left_out(f"처리 작업 {job.run_id}", f"결과 폴더가 나중 작업 {last.run_id}과 같아 기록만 담음") for job in earlier]
        chosen: list[ImageToSend] = []
        for item in rows["evidence"] if images else ():  # type: ignore[attr-defined]
            if item["source_type"] not in _IMAGES:
                continue
            if (image := self._image(item, runs)) is not None:
                chosen.append(image)
            else:
                missing.append(left_out(f"증거 {item['evidence_number']}의 원본 이미지", "이 PC에서 찾을 수 없는 파일"))
        try:
            plan = plan_export(rows, runs, chosen, extracted=extracted)
        except PackageError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        plan.left_out[:0] = missing
        return plan

    def _image(self, item: Mapping[str, object], runs: list[RunToSend]) -> ImageToSend | None:
        path = Path(str(item["original_path"] or ""))
        if not item["original_path"] or not path.is_file():
            return None
        parts = discover_e01_segments(path) if item["source_type"] == "e01" else discover_raw_parts_for_guidance(path)
        recorded: dict[str, Mapping[str, object]] = {}
        for run in runs:
            if run.evidence == item["citation_id"]:
                recorded.update(recorded_parts(self._store.get(run.run_id).summary or {}))
        return ImageToSend(str(item["citation_id"]), tuple(map(Path, parts)) or (path,), recorded)

    def described(self, case_id: str, *, extracted: bool, images: bool) -> dict[str, object]:
        plan = self.plan(case_id, extracted=extracted, images=images)
        rows = plan.case
        kinds = [str(item["source_type"]) for item in rows["evidence"]]  # type: ignore[attr-defined]
        number = str(rows["case"]["case_number"])  # type: ignore[index]
        return {
            "size_bytes": plan.size, "file_count": len(plan.members) + len(plan.databases) + 2, "runs": len(plan.runs), "images": len(plan.images),
            "extracted_bytes": plan.extracted_bytes, "extracted_count": plan.extracted_count, "left_out": plan.left_out[:200], "left_out_count": len(plan.left_out),
            "folder_evidence": sum(kind not in _IMAGES for kind in kinds), "notes": len(rows["notes"]),  # type: ignore[arg-type]
            "folder_report_items": self._report_items(rows, plan, of_images=False),
            "image_report_items": 0 if extracted else self._report_items(rows, plan, of_images=True),
            "suggested_path": str(default_output_parent(Path("/")) / f"{evidence_slug(number)}{SUFFIX}"),
        }  # fmt: skip

    def _report_items(self, rows: Mapping[str, object], plan: ExportPlan, *, of_images: bool) -> int:
        """How many marked items no report on the other PC can hold, because their files stay here."""
        folders = {item["citation_id"] for item in rows["evidence"] if (item["source_type"] in _IMAGES) == of_images}  # type: ignore[attr-defined]
        return sum(int(str(review_counts(self._store, run.run_id)["report_candidates"])) for run in plan.runs if run.evidence in folders)

    def export(self, case_id: str, *, path: str, extracted: bool, images: bool, actor: str) -> dict[str, object]:
        destination = Path(checked_output_path(path, label="사건 파일"))
        if destination.suffix.lower() != SUFFIX:
            destination = destination.with_name(destination.name + SUFFIX)
        plan = self.plan(case_id, extracted=extracted, images=images)
        self._check_destination(destination, plan)
        created = now_iso()

        def work(progress: Callable[[str, int, int], None], cancelled: threading.Event) -> dict[str, object]:
            work_folder = destination.with_name(f".rapidcase-{uuid.uuid4().hex[:12]}")
            self._note_folder("export", work_folder)
            params: dict[str, object] = {
                "path": str(destination), "extracted_files": extracted, "images": len(plan.images), "runs": [run.run_id for run in plan.runs],
                "left_out": len(plan.left_out),
            }  # fmt: skip

            def complete(sha256: str, size: int) -> None:
                # WHY: A folder can change owners between reads without changing any of the planned file timestamps.
                for run in plan.runs:
                    try:
                        self._store.get_for_outputs(run.run_id)
                    except (KeyError, RunControlConflict) as exc:
                        raise PackageError(f"내보내는 동안 처리 작업 {run.run_id}의 결과가 바뀌었습니다. 다시 내보내세요") from exc
                params.update(sha256=sha256, size_bytes=size)
                self._note_folder("export", work_folder, {"case_id": case_id, "actor": actor, "params": params})

            try:
                result = write_package(
                    plan, destination, work=work_folder, actor=actor, created_at=created, progress=progress, cancelled=cancelled, complete=complete
                )
                try:
                    self._workspace.intake.record(case_id, "case.exported", actor=actor, params=params)
                except BaseException:
                    # WHY: provenance: no case file leaves this PC without an entry in the audit.
                    destination.unlink(missing_ok=True)
                    raise
                return result
            finally:
                self._forget_folder()

        return self._start("export", work)

    def _check_folder(self, folder: Path) -> None:
        """Nothing is written beside or into evidence of any case, or into the results of a run."""
        if not folder.is_dir():
            raise HTTPException(status_code=422, detail=f"폴더가 없습니다: {folder}")
        for place in self._workspace.intake.evidence_places():
            beside = str(Path(place).parent)
            if path_within(str(folder), place) if Path(place).is_dir() else path_within(str(folder), beside) and path_within(beside, str(folder)):
                raise HTTPException(status_code=422, detail="증거가 있는 폴더에는 저장하지 않습니다. 다른 폴더를 고르세요")
        for job in self._store.list():
            output = job.output_dir()
            if output is not None and path_within(str(folder), str(output)):
                raise HTTPException(status_code=422, detail="처리 결과 폴더 안에는 저장하지 않습니다. 다른 폴더를 고르세요")

    def _check_destination(self, destination: Path, plan: ExportPlan) -> None:
        folder = destination.parent
        self._check_folder(folder)
        if destination.exists():
            raise HTTPException(status_code=409, detail=f"같은 이름의 파일이 이미 있습니다: {destination.name}")
        for item in plan.case["evidence"]:  # type: ignore[attr-defined]
            place = str(item["original_path"] or "")
            if place and not Path(place).is_dir() and path_within(str(folder), str(Path(place).parent)):
                raise HTTPException(status_code=422, detail="증거가 있는 폴더에는 저장하지 않습니다. 다른 폴더를 고르세요")
        needed = plan.size + sum(member.size for member in plan.databases) + _SPARE_BYTES
        if not plan.extracted:
            # WHY: format: the results and databases that hold small pictures are written again beside the case file first.
            needed += sum(member.size for member in (*plan.members, *plan.databases) if not member.name.startswith("images/"))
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
        self._check_folder(parent)

        def work(progress: Callable[[str, int, int], None], cancelled: threading.Event) -> dict[str, object]:
            target = parent / f"rapidtriage-received-{uuid.uuid4().hex[:12]}"
            self._note_folder("import", target)
            jobs: list[str] = []
            try:
                package, rows, digest = unpack_package(source, target, expected_sha256=expected_sha256, progress=progress, cancelled=cancelled)
                try:
                    return self._add(package, rows, digest, source=source, target=target, actor=actor, jobs=jobs, progress=progress)
                except BaseException:
                    for run_id in jobs:
                        self._store.remove(run_id, actor=actor or None)
                    remove_folder(target)
                    raise
            finally:
                self._forget_folder()

        return self._start("import", work)

    def _add(
        self,
        package: Package,
        rows: Mapping[str, object],
        digest: str,
        *,
        source: Path,
        target: Path,
        actor: str,
        jobs: list[str],
        progress: Callable[[str, int, int], None],
    ) -> dict[str, object]:
        """Add the unpacked case. The case itself comes last and in one step; ``jobs`` names what has to go again if it fails."""
        runs, images = received_runs(package, target, digest), received_images(package, target)
        progress("사건 등록", 1, 1)
        named: list[RunOfCase] = []
        for run in runs:
            job = self._store.import_completed_run(run.folder, owner=actor or None)
            jobs.append(job.run_id)
            named.append(RunOfCase(job.run_id, run.run_id, run.evidence, run.earlier))
        places, notes = self._checked_images(images, named, rows)
        notes += [f"{left_out(name, '')['name']}: 보낸 PC에서만 쓰는 기록의 이름이라 풀지 않음" for name in package.not_taken[:50]]

        def snapshot(case: Mapping[str, object], evidence: Mapping[str, object], run_id: str, there: Mapping[str, object]) -> Mapping[str, object]:
            job = self._store.get(run_id)
            built = build_processing_snapshot(run_request=job.request, case=case, evidence=evidence, origin="case-file", summary=job.summary)
            return {**built, **_kept_of_snapshot(there)}

        written = package.written()
        stayed = package.manifest.get("left_out_count")
        case_id = f"case-{uuid.uuid4().hex[:12]}"
        case = self._workspace.intake.receive_case(
            case_id=case_id, rows=rows, case_root=str(target), actor=actor, runs=named, snapshot=snapshot,
            places=places,
            received={
                "case_file": source.name, "case_file_sha256": digest, "written_by": written["actor"], "written_at": written["created_at"],
                "version": written["version"], "left_out": stayed if isinstance(stayed, int) else 0,
                "not_taken": package.not_taken[:50], "not_taken_count": len(package.not_taken),
            },
        )  # fmt: skip
        return {
            "case_id": case_id, "case_number": case["case_number"], "name": case["name"], "sha256": digest, "runs": len(jobs), "run_ids": jobs,
            "folder": str(target), "extracted_files": package.manifest.get("extracted_files") is True, "images": len(images), "notes": notes,
        }  # fmt: skip

    def _checked_images(
        self, images: list[ReceivedImage], runs: list[RunOfCase], rows: Mapping[str, object]
    ) -> tuple[dict[str, ImageOfCase], list[str]]:
        """The images by their evidence, and where they differ from what was processed and hashed on the other PC."""
        listed, audit = rows.get("evidence"), rows.get("audit")
        items = {str(item.get("citation_id")): item for item in listed if isinstance(item, Mapping)} if isinstance(listed, list) else {}
        places: dict[str, ImageOfCase] = {}
        notes: list[str] = []
        for image in images:
            recorded: dict[str, Mapping[str, object]] = {}
            for run in runs:
                if run.evidence_there == image.evidence:
                    recorded.update(recorded_parts(self._store.get(run.run_id).summary or {}))
            notes += image_notes(image.parts, recorded)
            item = items.get(image.evidence, {})
            stale = stale_hash(item, audit, image.parts, image.whole, recorded)
            if stale:
                notes.append(f"증거 {str(item.get('evidence_number') or '')[:50]}: {stale}")
            places[image.evidence] = ImageOfCase(str(image.path), stale, container_sha256(item, audit))
        return places, notes
