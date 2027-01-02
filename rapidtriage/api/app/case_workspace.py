"""Workspace case DB for the console's cases (AXIOM adoption E1).

One ``rapidtriage-cases.db`` per server (``RAPIDTRIAGE_CASES_DB``, else next to
the run job state ``runs.json``, else a per-process temp directory) holds the
cases the examiner creates: case info, evidence list, notes and the processing
snapshot of every run started for a case. Runs keep their own per-run
``rapidtriage-case.db`` (persist step); this DB only links runs to cases.
"""

from __future__ import annotations

import glob
import logging
import os
import re
import sqlite3
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import closing, contextmanager
from pathlib import Path
from urllib.parse import quote

from fastapi import HTTPException

from ...core.case_db import CaseDatabase
from ...core.case_db.base import now_iso
from ...core.case_db.intake import (
    CASES_DB_ENV,
    CASES_DB_NAME,
    EVIDENCE_HASH_LENGTHS,
    MEDIA_NOT_HASHED,
    CaseIntake,
    ensure_intake_schema,
)
from ...core.disk_image import RAW_IMAGE_SUFFIXES, is_raw_image_path
from ...core.e01 import is_e01_path
from ...core.e01_hash import run_e01_streaming_hash
from ...core.e01_native.media import starts_as_ewf
from ...core.evidence import discover_raw_parts_for_guidance, identify_evidence
from ...core.jobs import RunJob, RunJobStore, RunRequest
from ...core.local_paths import configured_root_entries, path_within
from ...core.private_files import ensure_owner_only, restrict_to_owner
from ...core.report_evidence import hash_damage_note
from ...core.run.profiles import RUN_PROFILES
from ...core.run_summary_file import RUN_SUMMARY_NAME
from ...core.sqlite_files import SIDECAR_SUFFIXES, sidecar
from .analyses import (
    ANALYSIS_OUTPUT_ROOTS_ENV,
    ANALYSIS_ROOTS_ENV,
    confine_path,
    extra_analysis_roots,
    lexical_absolute_path,
    same_folder_spelling,
    under_configured_roots,
)

LOGGER = logging.getLogger(__name__)
SNAPSHOT_FILE_NAME = "processing-snapshot.json"
_READER_WAIT_SECONDS = 1.0
#: Linked (already finished) runs get their snapshot file here, never in the run's output folder.
LINKED_SNAPSHOT_DIR = "rapidtriage-processing-snapshots"
SNAPSHOT_VERSION = "processing-snapshot-v1"
HEX_HASH = re.compile(r"^[0-9a-fA-F]+$")


def as_422(exc: HTTPException) -> HTTPException:
    """Path-policy errors (400/403 elsewhere) are request validation errors (422) on case routes."""
    return HTTPException(status_code=422, detail=exc.detail)


def checked_local_path(
    raw: str, *, label: str, confine_to_analysis_roots: bool = False, confine_to_output_roots: bool = False
) -> str:
    """Absolute local path or 422 (UNC, ``\\\\?\\``, relative, ``~``; outside the configured server roots).

    ``confine_to_analysis_roots`` = under ``RAPIDTRIAGE_ANALYSIS_ROOTS``,
    ``confine_to_output_roots`` = under ``RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS``;
    both = under either list. A list the operator did not set allows any local path
    (so with both flags, the path is confined only when both lists are set).
    Returned in the spelling of the root it is in (``same_folder_spelling``): the stored path
    never depends on another spelling (a link outside the roots) that could later point elsewhere.
    """
    wanted = ((ANALYSIS_ROOTS_ENV, confine_to_analysis_roots), (ANALYSIS_OUTPUT_ROOTS_ENV, confine_to_output_roots))
    configured = {env: extra_analysis_roots(env) for env, on in wanted if on}
    if not all(configured.values()):
        configured = {}
    try:
        lexical = lexical_absolute_path(raw, label=label)
        if configured:
            roots = [root for env_roots in configured.values() for root in env_roots]
            lexical = str(same_folder_spelling(Path(lexical), roots))
            confine_path(lexical, roots, label=label, scope="·".join(configured))
    except HTTPException as exc:
        raise as_422(exc) from exc
    return lexical


def inside_evidence_roots(path: str | Path) -> bool:
    """Whether ``path`` lies under an evidence root (``RAPIDTRIAGE_ANALYSIS_ROOTS``); false when unset.

    Also through case-insensitive / Unicode-normalization aliases of the
    evidence folders (``path_within`` compares the existing folders by identity).
    """
    return under_configured_roots(path, ANALYSIS_ROOTS_ENV) or any(
        path_within(str(path), root) for root in configured_root_entries(ANALYSIS_ROOTS_ENV)
    )


def output_inside_evidence_roots(path: str | Path) -> bool:
    """With both server root lists set: whether ``path`` lies under an evidence root (never an output target)."""
    return bool(extra_analysis_roots(ANALYSIS_OUTPUT_ROOTS_ENV)) and inside_evidence_roots(path)


def checked_output_path(raw: str, *, label: str) -> str:
    """An output folder: ``checked_local_path`` under the output roots, and never under an evidence root (422).

    An output root may be a parent of an evidence root (``OUTPUT_ROOTS=D:\\``,
    ``ANALYSIS_ROOTS=D:\\Evidence``): the evidence part is still refused.
    """
    lexical = checked_local_path(raw, label=label, confine_to_output_roots=True)
    if output_inside_evidence_roots(lexical):
        raise HTTPException(
            status_code=422,
            detail=f"{label} 경로를 허용하지 않습니다: 증거 루트({ANALYSIS_ROOTS_ENV}) 안에는 출력을 쓸 수 없습니다",
        )
    return lexical


def checked_run_summary_path(raw: str, *, label: str) -> Path:
    """The run summary file an import reads: ``raw`` (a run output folder or its summary) and,
    for a folder, its ``rapidtriage-run-summary.json`` each pass :func:`checked_output_path`.

    The child is checked again: a summary that is a link out of the output roots
    or into evidence is refused (422) like the folder itself. The result is never a
    folder (422), so no reader descends a second, unchecked level.
    """
    path = Path(checked_output_path(raw, label=label))
    if path.is_dir():
        path = Path(checked_output_path(str(path / RUN_SUMMARY_NAME), label=label))
    if path.is_dir():
        raise HTTPException(status_code=422, detail=f"{label} 경로를 허용하지 않습니다: {RUN_SUMMARY_NAME}이(가) 폴더입니다")
    return path


def run_output_write_problem(output_dir: str | Path) -> str | None:
    """Why a run's existing output folder must not be written while the output roots are set, else ``None``.

    A run registered before the roots were set (``runs.json``) or created with the
    old default (inside the evidence folder) keeps writing there through
    extract, notes, reports, bookmarks and analyses otherwise.
    """
    if not extra_analysis_roots(ANALYSIS_OUTPUT_ROOTS_ENV):
        return None
    if not under_configured_roots(output_dir, ANALYSIS_OUTPUT_ROOTS_ENV):
        return f"처리 작업 출력 폴더가 출력 루트({ANALYSIS_OUTPUT_ROOTS_ENV}) 밖에 있어 쓸 수 없습니다: {output_dir}"
    if output_inside_evidence_roots(output_dir):
        return f"처리 작업 출력 폴더가 증거 루트({ANALYSIS_ROOTS_ENV}) 안에 있어 쓸 수 없습니다: {output_dir}"
    return None


def refuse_unwritable_run_output(store: RunJobStore, run_id: str) -> None:
    """403 with :func:`run_output_write_problem` before a write into the run's output folder; an unknown run is the route's 404."""
    try:
        output_dir = store.get(run_id).output_dir()
    except KeyError:
        return
    problem = run_output_write_problem(output_dir) if output_dir is not None else None
    if problem is not None:
        raise HTTPException(status_code=403, detail=problem)


def path_keys(value: str) -> frozenset[str]:
    """The spellings of a path, also of one that does not exist yet: two paths that share one name the same place.

    CI runners spell the temp folder with an 8.3 short name on Windows or under /private on
    macOS; a resolved request path must still match a job's unresolved output folder.
    """
    absolute = os.path.normcase(os.path.abspath(value))
    try:
        return frozenset({absolute, os.path.normcase(os.path.realpath(value))})
    except OSError:
        return frozenset({absolute})


def same_output_path(left: str, right: str) -> bool:
    """Compare output folders even before a queued job creates them (:func:`path_keys`)."""
    return not path_keys(left).isdisjoint(path_keys(right))


def expected_hash_algorithm(value: str) -> str | None:
    text = value.strip()
    if not text:
        return None
    if not HEX_HASH.fullmatch(text) or len(text) not in EVIDENCE_HASH_LENGTHS:
        raise HTTPException(status_code=422, detail="기대 해시는 MD5(32자)·SHA-1(40자)·SHA-256(64자) 16진수여야 합니다")
    return EVIDENCE_HASH_LENGTHS[len(text)]


def validate_evidence_kind(path: Path, source_type: str) -> None:
    if not path.exists():
        raise HTTPException(status_code=422, detail=f"증거 경로가 없습니다: {path}")
    if source_type == "folder" and not path.is_dir():
        raise HTTPException(status_code=422, detail="폴더 증거는 폴더 경로여야 합니다")
    if source_type == "e01" and not (path.is_file() and is_e01_path(path)):
        raise HTTPException(status_code=422, detail="E01 증거는 .E01/.Ex01 이미지 파일이어야 합니다")
    if source_type == "raw" and not (path.is_file() and is_raw_image_path(path)):
        raise HTTPException(
            status_code=422,
            detail=f"RAW 증거는 RAW 디스크 이미지 파일이어야 합니다 ({', '.join(RAW_IMAGE_SUFFIXES)})",
        )


def raw_split_part_count(path: Path) -> int:
    """Segments of the raw split set ``path`` belongs to (1 = a single-file image)."""
    return len(discover_raw_parts_for_guidance(path)) if path.is_file() and is_raw_image_path(path) else 1


def infer_source_type(path: Path) -> str:
    """Registration kind of ``path``: the same names as the support check's adapters (``raw`` = raw-image)."""
    if path.is_dir():
        return "folder"
    if is_e01_path(path):
        return "e01"
    if is_raw_image_path(path):
        return "raw"
    return "export"


def run_readiness(path: Path) -> tuple[bool, str]:
    """``(runnable, reason)``: the same gate as ``validate_run_evidence_source`` (folders always run;
    a file runs only when an adapter can read it directly), with a Korean reason for register-only."""
    try:
        if path.is_dir():
            return True, ""
        if not path.exists():
            return False, f"증거 경로가 없습니다: {path}"
        if is_e01_path(path) and not starts_as_ewf(path):
            return False, "파일 내용이 E01 이미지가 아닙니다(비어 있거나 다른 형식의 파일). 이미지의 첫 조각(.E01)을 다시 고르세요"
        result = identify_evidence(path).to_dict()
    except OSError as exc:
        return False, f"증거를 읽을 수 없습니다: {exc}"
    if bool(result.get("can_extract")):
        return True, ""
    detected = str(result.get("detected_format") or path.suffix.lstrip(".") or "알 수 없음")
    return False, (
        f"바로 처리할 수 없는 형식입니다 ({detected}): 증거로 등록만 됩니다. "
        "마운트하거나 압축을 푼 폴더를 증거로 추가해 실행하세요"
    )


def evidence_slug(evidence_number: str) -> str:
    text = re.sub(r"[^\w.-]+", "-", evidence_number.strip(), flags=re.UNICODE).strip("-.")
    return text[:40] or "evidence"


def build_processing_snapshot(
    *,
    run_request: RunRequest,
    case: Mapping[str, object] | None,
    evidence: Mapping[str, object] | None,
    origin: str,
    summary: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Options fixed when a run starts (or, for a linked run, as recorded by the run)."""
    profile = RUN_PROFILES.get(run_request.mode)
    summary_profile = summary.get("profile") if isinstance(summary, Mapping) else None
    if isinstance(summary_profile, Mapping):
        profile_block = {"mode": run_request.mode, **{key: summary_profile.get(key) for key in (
            "description", "keywords", "artifacts_kinds", "file_scan_categories", "docs_extract_kinds",
            "file_extract_categories")}}
    elif profile is not None:
        profile_block = {
            "mode": profile.mode,
            "description": profile.description,
            "keywords": list(profile.keywords if run_request.keywords is None else run_request.keywords),
            "artifacts_kinds": list(profile.artifacts_kinds),
            "file_scan_categories": list(profile.file_scan_categories),
            "docs_extract_kinds": list(profile.docs_extract_kinds),
            "file_extract_categories": list(profile.file_extract_categories),
        }
    else:
        profile_block = {"mode": run_request.mode}
    snapshot: dict[str, object] = {
        "version": SNAPSHOT_VERSION,
        "captured_at": now_iso(),
        "origin": origin,
        "case": (
            {key: case.get(key) for key in (
                "case_id", "case_number", "name", "case_type", "examiner", "requester", "citation_prefix")}
            if case else None
        ),
        "evidence": (
            {key: evidence.get(key) for key in (
                "citation_id", "evidence_number", "display_name", "source_type", "path", "hash_status")}
            if evidence else None
        ),
        "request": run_request.to_dict(),
        "profile": profile_block,
    }
    if isinstance(summary, Mapping):
        for key in ("resource_caps",):
            if isinstance(summary.get(key), Mapping):
                snapshot[key] = dict(summary[key])  # type: ignore[index]
        safety = summary.get("safety")
        if isinstance(safety, Mapping):
            snapshot["safety"] = {key: safety.get(key) for key in (
                "dry_run", "read_only", "memory_cap_bytes", "memory_cap_source", "resume_effective",
                "known_good_hash_feeds", "hide_known_good") if key in safety}
    return snapshot


class CaseWorkspace:
    """Lazily opened workspace case DB plus the evidence-hash worker threads."""

    def __init__(self, store: RunJobStore, path: Path | None = None) -> None:
        self._store = store
        self._explicit = path
        self._lock = threading.Lock()
        self._intake: CaseIntake | None = None
        self._path: Path | None = None
        self._hash_threads: dict[str, threading.Thread] = {}
        # Citation ids whose hash worker this process started (running or finished).
        self._hash_started: set[str] = set()
        self._hash_progress: dict[str, tuple[float, float]] = {}
        self._readiness: dict[tuple[str, int, int], tuple[bool, str]] = {}
        # Rows saved as `hashing` before this server started have no worker any more.
        self._started_at = now_iso()

    def path(self) -> Path:
        if self._path is None:
            explicit = self._explicit or (Path(os.environ[CASES_DB_ENV]) if os.environ.get(CASES_DB_ENV) else None)
            if explicit is not None:
                self._path = explicit.expanduser().resolve()
            elif self._store.state_path is not None:
                self._path = self._store.state_path.parent / CASES_DB_NAME
            else:
                self._path = Path(tempfile.mkdtemp(prefix="rapidtriage-cases-")) / CASES_DB_NAME
                LOGGER.warning(
                    "no run state path and no %s: cases are kept in a temporary DB that is lost on exit: %s",
                    CASES_DB_ENV, self._path,
                )
        return self._path

    @property
    def intake(self) -> CaseIntake:
        with self._lock:
            if self._intake is None:
                path = self.path()
                path.parent.mkdir(parents=True, exist_ok=True)
                ensure_owner_only(path)
                for suffix in SIDECAR_SUFFIXES:
                    restrict_to_owner(sidecar(path, suffix))
                for backup in path.parent.glob(f"{glob.escape(path.name)}.schema-v*.bak"):
                    restrict_to_owner(backup)
                database = CaseDatabase(path)
                database.initialize()
                with database.connect() as connection:
                    ensure_intake_schema(connection)
                intake = CaseIntake(database.connect)
                # Hash workers do not survive a restart: store `interrupted` (audited) so the row
                # can be hashed again instead of reading `hashing` forever.
                for citation_id in intake.mark_interrupted_hashes(self._started_at):
                    LOGGER.warning("evidence hash interrupted by a server restart: %s", citation_id)
                self._intake = intake
            return self._intake

    def evidence_places(self) -> list[str]:
        """Where the evidence of every case lies, without making the list of cases; ``sqlite3.Error`` when it cannot be read."""
        kept = self._explicit or os.environ.get(CASES_DB_ENV) or self._store.state_path
        return self.reader().evidence_places() if kept and self.path().is_file() else []

    def reader(self) -> CaseIntake:
        """The list of cases for reading a name out of it: it writes nothing and gives up after a second.

        WHY: evidence: another program can hold the list for minutes, and an export of the records does without it."""

        # WHY: format: SQLite takes no server name in the address, so a network path stands behind an empty one.
        address = f"file://{'' if self.path().as_posix().startswith('/') else '/'}{quote(self.path().as_posix())}?mode=ro"

        @contextmanager
        def connect() -> Iterator[sqlite3.Connection]:
            with closing(sqlite3.connect(address, uri=True, timeout=_READER_WAIT_SECONDS)) as connection:
                connection.row_factory = sqlite3.Row
                yield connection

        return CaseIntake(connect)

    def linked_snapshot_dir(self, run_id: str) -> Path:
        return self.path().parent / LINKED_SNAPSHOT_DIR / evidence_slug(run_id)

    def hash_dir(self, case_id: str, citation_id: str) -> Path:
        return self.path().parent / "rapidtriage-evidence-hash" / evidence_slug(case_id) / evidence_slug(citation_id)

    # --- evidence hashing ------------------------------------------------------

    def start_hash(self, *, case_id: str, citation_id: str, path: Path, expected: str) -> None:
        thread = threading.Thread(
            target=self._hash_worker,
            args=(case_id, citation_id, path, expected.strip().lower()),
            name=f"rapidtriage-evidence-hash-{citation_id}",
            daemon=True,
        )
        with self._lock:
            self._hash_threads[citation_id] = thread
            self._hash_started.add(citation_id)
        thread.start()

    def _hash_worker(self, case_id: str, citation_id: str, path: Path, expected: str) -> None:
        started = time.monotonic()
        try:
            payload = run_e01_streaming_hash(
                source_path=path, output_dir=self.hash_dir(case_id, citation_id), overwrite=True,
                on_progress=lambda part: self._hash_progress.__setitem__(citation_id, (started, part)),
            )
            container_digests = {str(k): str(v) for k, v in dict(payload.get("digests") or {}).items()}
            media = payload.get("media") if isinstance(payload.get("media"), dict) else {}
            media_available = bool(media.get("available"))
            media_digests = (
                {str(k): str(v) for k, v in dict(media.get("digests") or {}).items()} if media_available else {}
            )
            embedded_hashes = (
                {str(k): str(v) for k, v in dict(media.get("embedded_hashes") or {}).items()}
                if media_available
                else {}
            )
            # WHY: an EWF's embedded hash covers decoded media bytes, so a comparison -- the user's
            # expected value or the EWF's own acquisition hash -- must use the media digest, never
            # the container-byte digest (#9 rework): a split-segment container digest never stands
            # in for the media digest when the media stream could not be decoded.
            source_is_e01 = bool((payload.get("source") or {}).get("supported_e01_extension"))
            if source_is_e01:
                compared_digests = media_digests if media_available else {}
            else:
                compared_digests = container_digests
            reference = ""
            if source_is_e01 and not media_available:
                algorithm = ""
                status = MEDIA_NOT_HASHED
                compared = "" if not expected else " 기대값과 비교하지 않았습니다."
                message = (
                    f"EWF 매체를 복호화할 수 없어 매체 해시를 계산하지 못했습니다(컨테이너 파일의 해시만 감사 기록에 있음).{compared} "
                    f"이유: {media.get('reason') or '알 수 없는 오류'}"
                )
            elif expected:
                algorithm = EVIDENCE_HASH_LENGTHS.get(len(expected), "")
                actual = compared_digests.get(algorithm, "")
                status = "matched" if actual and actual.lower() == expected else "mismatched"
                reference = "user_expected"
                scope_label = "EWF 매체(복호화) 바이트" if source_is_e01 else "파일 바이트"
                message = f"{scope_label} {algorithm.upper()} 기대값 {expected} / 계산값 {actual or '없음'}"
            elif media_available and embedded_hashes:
                algorithm = next(
                    (alg for alg in ("sha256", "sha1", "md5") if alg in embedded_hashes and alg in media_digests), ""
                )
                if algorithm:
                    actual = media_digests[algorithm]
                    embedded_value = embedded_hashes[algorithm]
                    status = "matched" if actual.lower() == embedded_value.lower() else "mismatched"
                    reference = "ewf_embedded"
                    message = (
                        f"EWF 내장 {algorithm.upper()} 매체 해시 {embedded_value} / 계산값 {actual}"
                    )
                else:
                    algorithm = ""
                    status, message = "computed", "EWF 내장 해시 알고리즘을 지원하지 않아 계산값만 기록했습니다"
            else:
                algorithm = ""
                status, message = "computed", "기대 해시가 없어 계산값만 기록했습니다 (파일·컨테이너 바이트 기준)"
            message += hash_damage_note(media)
            # The compared algorithm is stored with the outcome: the seal names it (audit 2026-11-29 #9).
            self.intake.set_evidence_hash(
                citation_id,
                status=status,
                message=message,
                digests=compared_digests,
                algorithm=algorithm,
                reference=reference,
                container_digests=container_digests,
            )
        except Exception as exc:  # recorded on the evidence row, never raised into the server
            LOGGER.warning("evidence hash failed for %s: %s", citation_id, exc)
            try:
                self.intake.set_evidence_hash(citation_id, status="failed", message=str(exc))
            except Exception:
                LOGGER.exception("could not record evidence hash failure for %s", citation_id)
        finally:
            with self._lock:
                self._hash_threads.pop(citation_id, None)
                self._hash_progress.pop(citation_id, None)

    def hash_running(self, citation_id: str) -> bool:
        with self._lock:
            thread = self._hash_threads.get(citation_id)
        return thread is not None and thread.is_alive()

    def join_hash_jobs(self, timeout: float = 30.0) -> None:
        """Tests: wait for the evidence-hash threads."""
        with self._lock:
            threads = list(self._hash_threads.values())
        for thread in threads:
            thread.join(timeout)

    def readiness(self, raw_path: str) -> tuple[bool, str]:
        """``run_readiness`` cached per (path, size, mtime): E01 identification probes the image."""
        path = Path(raw_path)
        try:
            stat = path.stat()
            key = (raw_path, stat.st_size, stat.st_mtime_ns)
        except OSError:
            return run_readiness(path)
        with self._lock:
            cached = self._readiness.get(key)
        if cached is None:
            cached = run_readiness(path)
            with self._lock:
                if len(self._readiness) > 512:
                    self._readiness.clear()
                self._readiness[key] = cached
        return cached

    def present_evidence(self, evidence: dict[str, object]) -> dict[str, object]:
        """Adds ``runnable``/``run_blocked_reason`` and resolves a ``hashing`` row with no live worker.

        A row whose worker this process started is re-read: the worker stores its result before
        it stops counting as running, so a still-``hashing`` row read before it finished shows
        the stored outcome instead of ``interrupted``. ``interrupted`` is reserved for rows this
        process never started a worker for and that were saved before it started (restart), or a
        worker of this process that ended without recording any outcome.
        """
        citation_id = str(evidence.get("citation_id") or "")
        if evidence.get("hash_status") == "hashing" and not self.hash_running(citation_id):
            with self._lock:
                started_here = citation_id in self._hash_started
            if started_here:
                evidence = self.intake.get_evidence(str(evidence["case_id"]), citation_id)
            if evidence.get("hash_status") == "hashing" and (
                started_here or str(evidence.get("added_at") or "") < self._started_at
            ):
                evidence = {**evidence, "hash_status": "interrupted", "hash_status_label": "해시 계산 중단됨 (서버 재시작)"}
        if evidence.get("hash_status") == "hashing" and (progress := self._hash_progress.get(citation_id)):
            started, part = progress
            elapsed = time.monotonic() - started
            evidence = {**evidence, "hash_progress": {
                "percent": int(part * 100),
                "remaining_seconds": round(elapsed * (1 - part) / part) if part and elapsed >= 5 else None,
            }}
        runnable, reason = self.readiness(str(evidence.get("path") or ""))
        return {**evidence, "runnable": runnable, "run_blocked_reason": reason}


def run_brief(store: RunJobStore, run_id: str) -> dict[str, object]:
    try:
        job: RunJob | None = store.get(run_id)
    except KeyError:
        job = None
    if job is None:
        return {"run_id": run_id, "exists": False, "status": "missing", "plan_outcome": None, "created_at": None, "completed_at": None,
                "mode": None, "root": None, "output_dir": None}
    return {
        "run_id": run_id,
        "exists": True,
        "status": job.status,
        "plan_outcome": job.plan_outcome,
        "created_at": job.created_at,
        "completed_at": job.completed_at,
        "mode": job.request.mode,
        "root": job.request.root,
        "output_dir": (job.summary or {}).get("output_dir") or job.request.output_dir,
    }
