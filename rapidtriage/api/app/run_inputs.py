"""Admit run inputs and bind their identities for both initial and retried runs."""

from __future__ import annotations

import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from fastapi import HTTPException

from ...core.approved_inputs import FileIdentity, approve_path, same_directory
from ...core.browse import foreign_path_message
from ...core.files import KNOWN_GOOD_FEED_FILE_SUFFIXES
from ...core.jobs import (
    RunJob,
    RunRequest,
    default_run_output_dir,
    fresh_retry_output_dir,
)
from ...core.rules import YARA_RULE_EXTS
from ...core.run.approved_image import image_input_paths
from ...core.run.output_check import (
    BLOCK,
    OutputCheck,
    OutputCheckTimeout,
    blocked,
    check_run_output,
    with_deadline,
)
from ...core.run.output_claim import used_output_problem as run_output_problem
from ...core.run.own_keywords import own_keywords
from ...core.run.plan import PlanTargetError, validate_skip_targets
from ...core.run.profiles import RunModeError
from .analyses import (
    ANALYSIS_OUTPUT_ROOTS_ENV,
    ANALYSIS_ROOTS_ENV,
    confine_path,
    extra_analysis_roots,
    lexical_absolute_path,
    same_folder_spelling,
)
from .case_workspace import as_422, checked_local_path, checked_output_path
from .models import RunCreateRequest, RunOutputCheckRequest


def checked_run_output_dir(output_dir: str | None, *, root: str, mode: str | None) -> str | None:
    """A run output folder inside ``RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS`` and outside the evidence roots (422 otherwise; R1·R10).

    ``None``/blank = the default folder: with the list set, that default must
    lie inside it too (and not in an evidence root), else the examiner is told
    to pick an output folder.
    """
    if output_dir and output_dir.strip():
        return checked_output_path(output_dir, label="출력 폴더")
    if extra_analysis_roots(ANALYSIS_OUTPUT_ROOTS_ENV):
        default = default_run_output_dir(Path(root).resolve(), mode)
        try:
            checked_output_path(str(default), label="기본 출력 폴더")
        except HTTPException as exc:
            raise HTTPException(
                status_code=422,
                detail=f"{exc.detail} 출력 폴더(output_dir)를 {ANALYSIS_OUTPUT_ROOTS_ENV} 안으로 지정하세요",
            ) from exc
    return None


def used_output_problem(output_dir: str | None, *, overwrite: bool) -> str | None:
    """Why a new run must not write to ``output_dir``: the results and marks of an earlier run are there."""
    problem = None if overwrite or not output_dir else run_output_problem(Path(output_dir))
    return f"{problem} 지워도 되면 고급 옵션의 '기존 출력 덮어쓰기'를 켜세요." if problem else None


def run_output_check(request: RunOutputCheckRequest) -> OutputCheck:
    """The folder a run with these settings would write to, and whether it can."""

    def resolve() -> tuple[Path, Path]:
        root = Path(checked_local_path(request.root, label="처리 작업 증거", confine_to_analysis_roots=True)).resolve()
        if not root.exists():
            raise HTTPException(status_code=422, detail=f"증거 경로가 없습니다: {root}. 경로와 드라이브 연결을 확인하세요.")
        return root, default_run_output_dir(root, request.mode)

    foreign = foreign_path_message(request.root)
    if foreign:
        raise HTTPException(status_code=400, detail=foreign)
    try:
        root, output_dir = with_deadline(resolve)
    except OutputCheckTimeout as exc:
        raise HTTPException(
            status_code=422,
            detail=f"증거 드라이브가 응답하지 않습니다: {request.root}. 드라이브 연결을 확인한 뒤 다시 시도하세요.",
        ) from exc
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"증거 경로를 읽을 수 없습니다: {request.root} ({exc})") from exc
    requested = (request.output_dir or "").strip()
    try:
        explicit = with_deadline(lambda: checked_run_output_dir(requested, root=str(root), mode=request.mode))
    except HTTPException as exc:
        return blocked(requested or output_dir, str(exc.detail))
    except OutputCheckTimeout:
        return blocked(
            requested or output_dir,
            "출력 드라이브가 응답하지 않습니다. 네트워크 드라이브 연결을 확인하거나 이 PC의 다른 폴더를 지정하세요.",
        )
    except OSError as exc:
        return blocked(requested or output_dir, f"출력 폴더를 확인할 수 없습니다 (원인: {exc}). 다른 폴더를 지정하세요.")
    checked = check_run_output(
        root,
        Path(explicit) if explicit else output_dir,
        allow_in_evidence=request.allow_output_in_evidence,
        read_only=request.read_only,
        read_image_on_demand=request.read_image_on_demand,
        place=str(explicit) if explicit else f"{output_dir.parent} 아래 새 폴더",
    )
    # WHY: overwriting is no way out of a folder that holds another evidence source, so that reason comes first.
    used = None if checked.level == BLOCK else used_output_problem(explicit, overwrite=request.overwrite)
    return blocked(explicit or output_dir, used) if used else checked


# WHY: the rule formats ``core.rules.detect_rule_format`` reads: YARA-lite, JSON, YAML.
RULE_FILE_SUFFIXES = frozenset({".json", ".yaml", ".yml", *YARA_RULE_EXTS})
RUN_INPUT_FILE_SCOPE = f"처리 작업 증거 루트·출력 폴더 또는 서버 허용 루트({ANALYSIS_ROOTS_ENV}·{ANALYSIS_OUTPUT_ROOTS_ENV})"


def run_input_file_roots(
    root: str, output_dir: str | Path, *, approved_folders: Sequence[str] = ()
) -> list[Path]:
    """Where a run may read a file the request names (rule file, known-good feed).

    The run's own evidence root and output folder (both already checked against
    the server roots) plus every configured server root. The run's own folders
    are the floor, so a deployment that set no root list still confines these
    files: a feed's bytes are copied into the output folder that the output-file
    API serves (``archive_known_good_feeds``) and a rule file is read and
    parsed, so an unconfined path hands server files to whoever holds a token.
    """
    # WHY: keep the approved canonical evidence path. Re-resolving it here could
    # add a different directory to the allowlist after capture_root checked it.
    outputs = extra_analysis_roots(ANALYSIS_OUTPUT_ROOTS_ENV)
    roots = [Path(root), *extra_analysis_roots(ANALYSIS_ROOTS_ENV), *outputs]
    for raw in (output_dir, *approved_folders):
        folder = Path(raw)
        try:
            resolved = (confine_path(str(folder), outputs, label="출력 폴더", scope=ANALYSIS_OUTPUT_ROOTS_ENV)
                        if outputs else folder.resolve())
        except HTTPException as exc:
            raise as_422(exc) from exc
        roots.extend((folder, resolved))
    return roots


def checked_run_input_file(
    raw: str, *, label: str, roots: list[Path], suffixes: frozenset[str] | set[str], allow_dir: bool = False,
    approved_inputs: dict[str, FileIdentity] | None = None,
) -> str:
    """A file a run reads: inside ``roots`` (422, like every other run path) and of a kind its reader supports (400).

    Returned in the spelling of the root it is in (``same_folder_spelling``), so a case or
    link variant of an allowed folder is stored as the path the check accepted."""
    try:
        lexical = str(same_folder_spelling(Path(lexical_absolute_path(raw, label=label)), roots))
        resolved = confine_path(lexical, roots, label=label, scope=RUN_INPUT_FILE_SCOPE)
    except HTTPException as exc:
        raise as_422(exc) from exc
    if approved_inputs is not None:
        # WHY: resolve the trusted root spelling only (e.g. /var on macOS). Every component
        # below it, including the leaf, must be link-free so the approved evidence is what is read.
        base = max((p for p in roots if Path(lexical).is_relative_to(p)), key=lambda p: len(p.parts))
        path = base.resolve() / Path(lexical).relative_to(base)
        try:
            if path != resolved:
                raise OSError(f"Link in approved input path: {lexical}")
            identity = approve_path(path)
            if not allow_dir and not stat.S_ISREG(identity[4]):
                raise OSError(f"Expected regular file: {path}")
        except OSError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        directory_allowed = allow_dir and stat.S_ISDIR(identity[4])
        lexical = str(path)
        approved_inputs[lexical] = identity
    else:
        directory_allowed = allow_dir and Path(lexical).is_dir()
    if not directory_allowed and Path(lexical).suffix.lower() not in suffixes:
        raise HTTPException(
            status_code=400,
            detail=f"{label} 파일 형식을 지원하지 않습니다({', '.join(sorted(suffixes))}): {lexical}",
        )
    return lexical


@dataclass
class RunInputApproval:
    root: str = ""
    identities: dict[str, FileIdentity] = field(default_factory=dict)

    def capture_root(self, checked_root: str) -> None:
        roots = extra_analysis_roots(ANALYSIS_ROOTS_ENV)
        try:
            path = (confine_path(checked_root, roots, label="처리 작업 증거", scope=ANALYSIS_ROOTS_ENV)
                    if roots else Path(checked_root).resolve())
            identity = approve_path(path)
            members = image_input_paths(path) if stat.S_ISREG(identity[4]) else [path]
            self.root = str(members[0])
            self.identities[self.root] = identity
            for member in members[1:]:
                if roots:
                    confine_path(str(member), roots, label="처리 작업 증거", scope=ANALYSIS_ROOTS_ENV)
                segment = approve_path(member)
                if not stat.S_ISREG(segment[4]):
                    raise OSError(f"Expected regular image segment: {member}")
                self.identities[str(member)] = segment
        except HTTPException as exc:
            raise as_422(exc) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=400, detail=f"경로가 없습니다: {exc.filename}") from exc
        except OSError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


def checked_run_inputs(
    root: str,
    rules: str | None,
    known_good_hash_feeds: Sequence[str],
    *,
    mode: str,
    read_only: bool,
    allow_output_in_evidence: bool = False,
    output_dir: str | None,
    approved_folders: Sequence[str] = (),
    approval: RunInputApproval | None = None,
) -> tuple[str, str | None, str | None, tuple[str, ...]]:
    """Every path a run request names: ``root``, output folder, rule file, known-good feeds (422/400; R1·R10).

    ``root`` follows ``RAPIDTRIAGE_ANALYSIS_ROOTS`` and the output folder
    ``RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS``; the rule file and the feeds must lie
    under the run's own root/output folder or a configured root
    (``run_input_file_roots``), which also holds with neither list set.
    """
    # WHY: a path from the other OS is named before the root list is consulted: "윈도우 경로입니다 …"
    # tells the examiner what to type, where a confinement 422 only says the evidence path is
    # outside the roots.
    foreign = foreign_path_message(root)
    if foreign:
        raise HTTPException(status_code=400, detail=foreign)
    checked_root = checked_local_path(root, label="처리 작업 증거", confine_to_analysis_roots=True)
    checked_output = checked_run_output_dir(output_dir, root=checked_root, mode=mode)
    try:
        # WHY: probing the evidence root (is_file/resolve) raises EACCES on a folder the service
        # account cannot traverse: that is the examiner's path, a 400, not a crash report.
        own_output = checked_output or default_run_output_dir(Path(checked_root).resolve(), mode)
        root_exists = Path(checked_root).exists()
    except OSError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if root_exists:
        output_check = check_run_output(
            Path(checked_root), Path(own_output), allow_in_evidence=allow_output_in_evidence, read_only=read_only,
            measure_space=False,
        )
        if output_check.level == BLOCK:
            raise HTTPException(status_code=422, detail=output_check.message)
    if approval is None:
        input_root = str(Path(checked_root).resolve())
    else:
        approval.capture_root(checked_root)
        input_root = approval.root
    file_roots = run_input_file_roots(input_root, own_output, approved_folders=approved_folders)
    if input_root != checked_root:
        file_roots.insert(0, Path(checked_root))
    checked_rules = (
        checked_run_input_file(
            rules, label="규칙 파일", roots=file_roots, suffixes=RULE_FILE_SUFFIXES,
            approved_inputs=approval.identities if approval else None,
        )
        if rules and rules.strip()
        else None
    )
    feeds = tuple(
        checked_run_input_file(
            path.strip(),
            label="알려진 정상 해시 목록",
            roots=file_roots,
            suffixes=KNOWN_GOOD_FEED_FILE_SUFFIXES,
            allow_dir=True,
            approved_inputs=approval.identities if approval else None,
        )
        for path in known_good_hash_feeds
        if path.strip()
    )
    return checked_root, checked_output, checked_rules, feeds


def run_request_from_body(request: RunCreateRequest, *, root: str | None = None, output_dir: str | None = None) -> RunRequest:
    """``RunRequest`` for a ``POST /api/runs`` body (also case runs: ``root``/``output_dir`` overrides).

    Paths are confined to the server roots and to the run's own folders
    (``checked_run_inputs``; 422/400). ``skip_groups``/``skip_tasks`` are
    run-plan ids (400 with a Korean message for unknown or unskippable ids).
    """
    approval = RunInputApproval()
    root, output_dir, rules, known_good_hash_feeds = checked_run_inputs(
        root if root is not None else request.root,
        request.rules,
        request.known_good_hash_feeds,
        mode=request.mode,
        read_only=request.read_only,
        allow_output_in_evidence=request.allow_output_in_evidence,
        output_dir=output_dir if output_dir is not None else request.output_dir,
        approval=approval,
    )
    used = used_output_problem(output_dir, overwrite=request.overwrite or request.resume)
    if used:
        raise HTTPException(status_code=409, detail=used)
    skip_groups: tuple[str, ...] = ()
    skip_tasks: tuple[str, ...] = ()
    if request.skip_groups or request.skip_tasks:
        try:
            groups, tasks = validate_skip_targets(request.mode, request.skip_groups, request.skip_tasks)
        except PlanTargetError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        skip_groups, skip_tasks = tuple(groups), tuple(tasks)
    try:
        keywords = own_keywords(request.mode, request.keywords)
    except RunModeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return RunRequest(
        approved_inputs=approval.identities,
        approved_root=approval.root,
        root=root,
        mode=request.mode,
        output_dir=output_dir,
        input_kind=request.input_kind,
        rules=rules,
        dry_run=request.dry_run,
        read_only=request.read_only,
        max_extract_size_bytes=request.max_extract_size_bytes,
        max_file_count=request.max_file_count,
        memory_cap_bytes=request.memory_cap_bytes,
        e01_partition_start_sector=request.e01_partition_start_sector,
        overwrite=request.overwrite,
        resume=request.resume,
        extract=request.extract,
        known_good_hash_feeds=known_good_hash_feeds,
        media_hash_profile=request.media_hash_profile,
        hide_known_good=request.hide_known_good,
        known_good_max_hash_bytes=request.known_good_max_hash_bytes,
        skip_groups=skip_groups,
        skip_tasks=skip_tasks,
        keywords=keywords,
        memory_residue=request.memory_residue,
        read_image_on_demand=request.read_image_on_demand,
        allow_output_in_evidence=request.allow_output_in_evidence,
    )


def check_retry_paths(job: RunJob, *, resume: bool, lookup: Callable[[str], RunJob | None] | None = None) -> RunRequest:
    """A retry re-runs the stored request: its paths must still be inside the server roots.

    A run registered before the roots were set (``runs.json``) or imported is
    otherwise re-run against evidence or into a folder outside them. A retry
    copies the rule file and feeds unchanged while its output folder moves, so
    those stored paths may also lie in an output folder of a run earlier in the
    retry chain (``retry_of_run_id`` up to the first request, ``lookup`` finds
    each run): the folder that request approved them in. A folder counts only
    while it still passes the output-folder check, and only the stored paths are
    read from it.
    """
    request = job.request
    target = job.output_dir() if resume else fresh_retry_output_dir(job)
    approval = RunInputApproval()
    root, _, rules, feeds = checked_run_inputs(
        request.root,
        request.rules,
        request.known_good_hash_feeds,
        mode=request.mode,
        read_only=request.read_only,
        allow_output_in_evidence=request.allow_output_in_evidence,
        output_dir=str(target) if target is not None else None,
        approved_folders=retry_chain_output_folders(job, lookup),
        approval=approval,
    )
    if request.approved_inputs:
        for name in request.approved_inputs.keys() | approval.identities.keys():
            previous = request.approved_inputs.get(name)
            current = approval.identities.get(name)
            # WHY: a folder (the evidence root, a feed folder) stays the same folder while entries
            # come and go below it (run outputs, a .DS_Store); its members are captured anew.
            if previous and current and stat.S_ISDIR(previous[4]) and same_directory(previous, current):
                continue
            if previous != current:
                raise HTTPException(status_code=422, detail=f"Approved input changed before retry: {name}")
    return replace(request, root=root, rules=rules, known_good_hash_feeds=feeds,
                   approved_root=approval.root, approved_inputs=approval.identities)


def retry_chain_output_folders(job: RunJob, lookup: Callable[[str], RunJob | None] | None) -> tuple[str, ...]:
    """Output folders (as requested and as resolved) of ``job`` and every run it retries that still pass the output-folder check."""
    folders: list[str] = []
    seen: set[str] = set()
    current: RunJob | None = job
    while current is not None and current.run_id not in seen:
        seen.add(current.run_id)
        request = current.request
        resolved = current.output_dir()
        for candidate in (request.output_dir, str(resolved) if resolved is not None else None):
            if not candidate or candidate in folders:
                continue
            try:
                checked = checked_run_output_dir(candidate, root=request.root, mode=request.mode)
            except HTTPException:
                continue
            if checked:
                folders.append(checked)
        current = lookup(current.retry_of_run_id) if lookup is not None and current.retry_of_run_id else None
    return tuple(folders)
