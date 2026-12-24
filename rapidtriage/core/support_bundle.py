"""The support bundle: a ZIP the user sends to get help with a failure.

It holds versions and engine state, the end of the log, recent crash reports and, for one run, its
plan, step statuses and counts. Every text goes through one :class:`~.redaction.Scrubber`; from a run only
listed fields are copied, so evidence content, evidence file names and paths never enter the file.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sqlite3
import zipfile
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from .. import __version__
from .app_log import read_log_tail
from .case_db.intake import CASES_DB_ENV, CASES_DB_NAME
from .crash import list_crash_reports, read_crash_report, scrub_crash_report
from .doctor import run_doctor
from .redaction import Scrubber
from .run_summary_file import read_run_summary_bytes
from .sqlite_files import sqlite_file_uri

LOG_TAIL_BYTES = 512 * 1024
MAX_CRASH_REPORTS = 10
MAX_STATE_BYTES = 256 * 1024 * 1024
_CRASH_FIELDS = ("crash_id", "generated_at", "exception", "runtime", "context")
_TIMES = ("created_at", "started_at", "completed_at", "updated_at")
_OPTION_FIELDS = (
    "input_kind", "dry_run", "read_only", "max_extract_size_bytes", "max_file_count", "memory_cap_bytes",
    "e01_partition_start_sector", "overwrite", "resume", "extract", "hide_known_good", "known_good_max_hash_bytes",
    "case_db", "media_hash_profile", "skip_groups", "skip_tasks", "memory_residue",
)
_CASE_NAME_COLUMNS = ("case_id", "case_number", "name", "examiner", "requester", "organization", "description")
_TASK_FIELDS = (
    "id", "label", "status", "reason", "started_at", "finished_at", "duration_ms", "artifact_count", "rows_so_far",
    "parser_error_count", "reused",
)

README = """RapidTriage 지원 묶음
=====================

문제를 확인하는 데 필요한 진단 정보만 모은 파일입니다. 자동으로 전송되지 않습니다.
보내기 전에 각 파일을 메모장으로 열어 내용을 확인하세요.

들어 있는 것
- versions.json: RapidTriage·Python·Windows 버전과 구성 요소·엔진 점검 결과
- log.txt: 프로그램 로그의 마지막 부분
- crash-reports/: 최근 오류 보고서(최대 {max_reports}건)
{run_line}

들어 있지 않은 것
- 증거 파일의 내용, 증거 파일의 이름과 경로
- 분석 결과 행, 검토 표시, 메모, 보고서
- 케이스 DB, 케이스 이름과 번호, 접속 토큰

자동으로 지운 것
- 파일 경로와 이름, 사용자·PC 이름, 이메일 주소, 토큰과 비밀번호, IP 주소
- 지운 자리는 <경로>, <파일>, <이름>, <이메일>, <토큰>, <비밀값>, <주소>, <값>으로 표시됩니다.

주의: 로그의 자유 문장에서는 규칙으로 찾아 지우므로 모든 이름을 찾는다고 보장하지 않습니다.
남아 있는 이름이나 사건 정보가 보이면 그 부분을 지운 뒤 보내세요.
{problems}"""
_RUN_LINE = "- run.json: 선택한 처리 작업의 계획, 단계별 상태, 건수, 오류 종류(오류 문장 원문은 넣지 않음)"
_NO_RUN_LINE = "- 처리 작업 정보는 선택하지 않아 넣지 않았습니다."


@dataclass(frozen=True)
class RunDiagnostics:
    """What is known about one run: its job record (``None`` for a CLI run), progress and summary."""

    job: Mapping[str, object] | None
    progress: Mapping[str, object] | None
    summary: Mapping[str, object] | None


def _mapping(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def _rows(value: object) -> list[Mapping[str, object]]:
    return [row for row in value if isinstance(row, Mapping)] if isinstance(value, (list, tuple)) else []


def _picked(source: Mapping[str, object], fields: Iterable[str]) -> dict[str, object]:
    return {name: source[name] for name in fields if source.get(name) is not None}


def _numbers(source: Mapping[str, object]) -> dict[str, object]:
    return {key: value for key, value in source.items() if isinstance(value, (bool, int, float))}


def _error(source: Mapping[str, object]) -> dict[str, object]:
    return _picked(source, ("stage", "error_type", "code", "failure"))


def _plan(plan: Mapping[str, object]) -> dict[str, object]:
    return {
        **_picked(plan, ("version", "outcome", "started_at", "finished_at")),
        "groups": [
            {
                **_picked(group, ("id", "label", "status")),
                "counts": _numbers(_mapping(group.get("counts"))),
                "tasks": [_picked(task, _TASK_FIELDS) for task in _rows(group.get("tasks"))],
            }
            for group in _rows(plan.get("groups"))
        ],
    }


def run_diagnostics(run: RunDiagnostics) -> dict[str, object]:
    """The allow-listed facts of ``run``: no messages, paths or names taken from the evidence."""
    job, progress, summary = _mapping(run.job), _mapping(run.progress), _mapping(run.summary)
    request = _mapping(job.get("request"))
    plan = _mapping(progress.get("plan")) or _mapping(summary.get("plan"))
    return {
        "run_id": job.get("run_id"),
        "status": job.get("status") or progress.get("status"),
        "mode": request.get("mode") or summary.get("mode"),
        **_picked(job, (*_TIMES, "origin", "error_type", "failure", "retry_attempt")),
        "options": _picked(request, _OPTION_FIELDS),
        "steps": [_picked(step, ("name", "status", "started_at", "completed_at")) for step in _rows(job.get("steps"))],
        "progress": {
            **_picked(progress, ("status", "stage", *_TIMES, "completed_count", "error_count", "total_count")),
            "error": _error(_mapping(progress.get("error"))) or None,
            "completed_stages": [
                {**_picked(stage, ("stage", "status", *_TIMES)), **_numbers(stage)}
                for stage in _rows(progress.get("completed_stages"))
            ],
            "write_errors": [_picked(row, ("at", "error_type")) for row in _rows(progress.get("write_errors"))],
        },
        "plan": _plan(plan) if plan else None,
        "counts": _numbers(_mapping(summary.get("summary"))),
    }


@dataclass(frozen=True)
class PrivateValues:
    """Values known to identify a person or a case; they are removed wherever they occur."""

    names: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)

    def add_run(self, root: object, output_dir: object, owner: object) -> None:
        self.paths.extend(value for value in (root, output_dir) if isinstance(value, str) and value)
        if isinstance(owner, str) and owner:
            self.names.append(owner)


def saved_private_values(state_path: Path) -> PrivateValues:
    """Owners and folders of the saved run list, read without opening a run store (which would change it)."""
    try:
        payload = json.loads(read_run_summary_bytes(state_path, max_bytes=MAX_STATE_BYTES).decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        payload = None
    values = PrivateValues(names=case_private_names(workspace_case_db(state_path)))
    for record in _rows(_mapping(payload).get("runs")):
        request = _mapping(record.get("request"))
        values.add_run(request.get("root"), request.get("output_dir"), record.get("owner"))
    return values


def case_private_names(database: Path) -> list[str]:
    """Case names, numbers and people in the workspace case DB, read-only (empty when it cannot be read)."""
    if not database.is_file():
        return []
    names: list[str] = []
    try:
        connection = sqlite3.connect(sqlite_file_uri(database.resolve()), uri=True, timeout=2)
        try:
            rows = connection.execute("SELECT * FROM case_record")
            wanted = [index for index, column in enumerate(rows.description) if column[0] in _CASE_NAME_COLUMNS]
            for row in rows.fetchmany(10_000):
                names.extend(row[index] for index in wanted if isinstance(row[index], str))
        finally:
            connection.close()
    except (sqlite3.Error, OSError):
        return []
    return [name for name in names if len(name) <= 100]


def workspace_case_db(state_path: Path) -> Path:
    override = os.environ.get(CASES_DB_ENV)
    return Path(override).expanduser() if override else state_path.with_name(CASES_DB_NAME)


def _json(payload: object) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n"


def _crash_reports(scrubber: Scrubber) -> Iterator[tuple[str, str]]:
    for item in list_crash_reports(limit=MAX_CRASH_REPORTS)["reports"]:
        crash_id = str(item["crash_id"])
        try:
            payload = read_crash_report(crash_id)["payload"]
        except FileNotFoundError:
            continue
        yield f"crash-reports/{crash_id}.json", _json(scrub_crash_report(_picked(payload, _CRASH_FIELDS), scrubber))


def write_support_bundle(
    output: IO[bytes],
    *,
    private: PrivateValues,
    run: RunDiagnostics | None = None,
) -> list[str]:
    """Write the ZIP into ``output``; returns the names of the files in it."""
    scrubber = Scrubber(private.names)
    paths = list(private.paths)
    if run is not None:
        folders = (_mapping(run.progress).get("run_root"), _mapping(run.summary).get("output_dir"))
        paths.extend(folder for folder in folders if isinstance(folder, str))
    for path in paths:
        scrubber.learn_path(path)

    problems: list[str] = []
    try:
        log = read_log_tail(LOG_TAIL_BYTES)
    except OSError as exc:
        log = ""
        problems.append(f"- 로그 파일을 읽지 못해 넣지 못했습니다({type(exc).__name__}).")
    reports: list[tuple[str, str]] = []
    try:
        reports.extend(_crash_reports(scrubber))
    except OSError as exc:
        problems.append(f"- 오류 보고서를 읽지 못해 일부를 넣지 못했습니다({type(exc).__name__}).")
    versions = {
        "rapidtriage": __version__,
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "doctor": run_doctor(include_port_check=False, write_probe=False),
    }
    readme = README.format(
        max_reports=MAX_CRASH_REPORTS,
        run_line=_RUN_LINE if run is not None else _NO_RUN_LINE,
        problems="\n넣지 못한 것\n" + "\n".join(problems) + "\n" if problems else "",
    )
    entries = [
        ("README.txt", "\ufeff" + readme),
        ("versions.json", _json(scrubber.payload(versions))),
        ("log.txt", scrubber.text(log) or "저장된 로그가 없습니다.\n"),
        *reports,
    ]
    if run is not None:
        entries.append(("run.json", _json(scrubber.payload(run_diagnostics(run)))))
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, text in entries:
            archive.writestr(name, text.encode("utf-8", "backslashreplace"))
    return [name for name, _text in entries]
