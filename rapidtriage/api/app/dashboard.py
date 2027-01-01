"""Read-only helpers behind the console 접수 dashboard (plan §9 X1/X2/X17).

* case notes — examiner name + case summary stored as JSON next to the run
  outputs (``<output_dir>/rapidtriage-case-notes.json``);
* evidence source — image name/size and the partition rows the image stage
  recorded (``rapidtriage-e01.json`` ``partition_selection.partition_browser_rows``);
* export history — case report formats, reviewer bundle, submission manifest,
  validation package, artifact workbook and row extracts already written under the output dir.

Nothing here parses evidence or changes recovery behaviour; it only reads
files the run (or earlier console actions) already produced.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from fastapi import HTTPException

from ...core.audit import REPLACE_ATTEMPTS, REPLACE_RETRY_SECONDS, write_text_atomic
from ...core.bundle import recorded_archive_sha256
from ...core.case_report import case_report_export_paths
from ...core.e01_native.partitions import READABLE_FILESYSTEMS, RECOGNIZED_KEY
from ...core.jobs import RunJob, RunJobStore, read_output_json
from ...core.run.profiles import RUN_PROFILES
from ...core.selection_export import SELECTION_COMMAND
from ...core.textnorm import normalize_search_text
from .helpers import (
    default_artifact_export_path,
    default_case_report_path,
    default_reviewer_bundle_dir_path,
    default_run_validation_package_path,
    default_submission_manifest_path,
    get_output_path,
    job_output_dir,
    run_output_dir_or_none,
    served_run_output_dir,
)
from .tree import build_run_issues
from .triage_flags import tree_flags_section

CASE_NOTES_FILE_NAME = "rapidtriage-case-notes.json"
CASE_NOTES_PROFILE = "rapidtriage-case-notes-v1"
IMAGE_OUTPUT_NAMES = ("e01", "disk_image", "virtual_disk", "archive_image")
EXTRACT_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
EXPORT_HISTORY_MAX = 200
_CASE_NOTES_WRITE_LOCK = threading.Lock()


# --- case notes -------------------------------------------------------------


def case_notes_path(output_dir: Path) -> Path:
    return output_dir / CASE_NOTES_FILE_NAME


def read_case_notes(output_dir: Path | None) -> dict[str, Any]:
    """Stored notes, or empty strings when no notes file exists yet.

    A notes file that exists but cannot be read or parsed is a 500 naming the file, so a
    damaged file is never shown to the examiner as "no notes".
    """
    empty: dict[str, Any] = {"examiner": "", "summary": "", "updated_at": None, "updated_by": None, "exists": False}
    if output_dir is None:
        return empty
    path = case_notes_path(output_dir)
    for attempt in range(REPLACE_ATTEMPTS):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            break
        except FileNotFoundError:
            # WHY: on a busy Windows the evidence notes file has no name for a moment inside os.replace; no writer is inside while we hold the lock.
            with _CASE_NOTES_WRITE_LOCK:
                if not path.exists():
                    return empty
        except PermissionError as exc:
            # WHY: Windows denies opening the evidence notes file while a writer's os.replace swaps it in; retry like the writer does.
            if attempt == REPLACE_ATTEMPTS - 1:
                raise HTTPException(status_code=500, detail=f"케이스 노트 파일을 읽을 수 없습니다 ({path.name}): {exc}") from exc
            time.sleep(REPLACE_RETRY_SECONDS)
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=500, detail=f"케이스 노트 파일을 읽을 수 없습니다 ({path.name}): {exc}") from exc
    else:
        raise HTTPException(status_code=500, detail=f"케이스 노트 파일을 읽을 수 없습니다 ({path.name})")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=500, detail=f"케이스 노트 파일 형식이 올바르지 않습니다 ({path.name})")
    return {
        "examiner": str(payload.get("examiner") or ""),
        "summary": str(payload.get("summary") or ""),
        "updated_at": payload.get("updated_at"),
        "updated_by": payload.get("updated_by"),
        "exists": True,
    }


def write_case_notes(output_dir: Path, *, examiner: str, summary: str, updated_by: str | None) -> dict[str, Any]:
    """Last write wins; ``updated_by`` is the server's actor (per-user token / RAPIDTRIAGE_REVIEWER).

    Writers are serialized and each replaces the file atomically, so concurrent saves never
    fail and a reader never sees a half-written file.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    path = case_notes_path(output_dir)
    with _CASE_NOTES_WRITE_LOCK:
        payload = {
            "profile_version": CASE_NOTES_PROFILE,
            "examiner": examiner,
            "summary": summary,
            "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "updated_by": updated_by,
        }
        write_text_atomic(path, json.dumps(payload, ensure_ascii=False, indent=2))
    return {**payload, "exists": True}


def notes_output_dir(job: RunJob) -> Path:
    if job.summary is not None:
        try:
            return served_run_output_dir(job)
        except RuntimeError:
            pass
    output_dir = job_output_dir(job)
    if output_dir is None:
        raise HTTPException(status_code=409, detail="run has no output directory yet")
    return output_dir


def apply_case_notes_to_report_metadata(metadata: dict[str, Any], output_dir: Path | None) -> dict[str, Any]:
    """Fill empty report fields from the case notes (explicit request values win)."""
    notes = read_case_notes(output_dir)
    if not metadata.get("investigator") and notes["examiner"]:
        metadata["investigator"] = notes["examiner"]
    if not metadata.get("scope") and notes["summary"]:
        metadata["scope"] = notes["summary"]
    return metadata


# --- evidence source --------------------------------------------------------


def _int_or_none(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def _integrity_size(integrity: object) -> int | None:
    if isinstance(integrity, Mapping):
        return _int_or_none(integrity.get("size"))
    if isinstance(integrity, list):
        sizes = [_int_or_none(item.get("size")) for item in integrity if isinstance(item, Mapping)]
        known = [size for size in sizes if size is not None]
        return sum(known) if known else None
    return None


def _partition_rows(payload: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    selection = payload.get("partition_selection")
    if isinstance(selection, Mapping) and isinstance(selection.get("partition_browser_rows"), list):
        rows = selection["partition_browser_rows"]
        if rows:
            return [row for row in rows if isinstance(row, Mapping)]
    browser = payload.get("partition_browser")
    if isinstance(browser, Mapping) and isinstance(browser.get("rows"), list) and browser["rows"]:
        return [row for row in browser["rows"] if isinstance(row, Mapping)]
    table = payload.get("partition_table")
    return [row for row in table if isinstance(row, Mapping)] if isinstance(table, list) else []


def _normalize_partitions(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    selection = payload.get("partition_selection") if isinstance(payload.get("partition_selection"), Mapping) else {}
    selected_sector = _int_or_none(selection.get("selected_start_sector"))
    if selected_sector is None:
        selected_sector = _int_or_none(payload.get("partition_start_sector"))
    partitions: list[dict[str, Any]] = []
    for index, row in enumerate(_partition_rows(payload), start=1):
        start = _int_or_none(row.get("start_sector"))
        partitions.append(
            {
                # Position in the on-disk table (1-based): the native decoder numbers GPT/MBR entries
                # from 0 and Sleuth Kit from 1, and `partition_number or slot or index` turned entry 0
                # into a duplicate of entry 1 (two "파티션 1" rows, a crash in the console tree).
                "number": index,
                "description": str(row.get("description") or ""),
                "filesystem": str(row.get("filesystem_guess") or "unknown"),
                "size_bytes": _int_or_none(row.get("size_bytes")),
                "start_sector": start,
                "byte_offset": _int_or_none(row.get("byte_offset")),
                "selected": bool(row.get("selected_for_recovery"))
                or (selected_sector is not None and start == selected_sector),
                "recommended": bool(row.get("recommended_for_recovery")),
                "readable": row.get("filesystem_guess") in READABLE_FILESYSTEMS and bool(row.get(RECOGNIZED_KEY, True)),
            }
        )
    return partitions


# WHY: a run analysed before the partition-gap feature landed has no stored report; the computed
# lines are cached in-process per (run_id, output file mtime) so a repeat dashboard read never
# re-reads the image (N21 evidence: the E3-era run summaries this backfills).
_PARTITION_GAP_CACHE: dict[tuple[str, float], list[str]] = {}
_PARTITION_GAP_CACHE_LOCK = threading.Lock()


def _partition_gap_lines(payload: Mapping[str, Any], *, run_id: str, output_path: Path | None) -> list[str]:
    # WHY: unpartitioned sectors can hold evidence bytes a partition-only view never reads.
    report = payload.get("partition_gap_report")
    if isinstance(report, Mapping) and isinstance(report.get("lines"), list):
        return [str(line) for line in report["lines"] if str(line)]
    table = payload.get("partition_table")
    source_path = payload.get("source_path")
    if not isinstance(table, list) or not table or output_path is None or not isinstance(source_path, str) or not source_path:
        return []
    try:
        mtime = output_path.stat().st_mtime
    except OSError:
        return []
    cache_key = (run_id, mtime)
    with _PARTITION_GAP_CACHE_LOCK:
        cached = _PARTITION_GAP_CACHE.get(cache_key)
    if cached is not None:
        return cached
    image = Path(source_path).expanduser()
    if not image.is_file():
        # WHY: an image file unreachable from this server (N21 evidence) must never fail the dashboard read.
        return []
    from ...core.e01_native import partition_gap_facts

    rows = [row for row in table if isinstance(row, Mapping)]
    facts = partition_gap_facts(image, rows)
    lines = [str(line) for line in facts.get("lines") or [] if str(line)]
    with _PARTITION_GAP_CACHE_LOCK:
        _PARTITION_GAP_CACHE[cache_key] = lines
    return lines


def build_evidence_source(store: RunJobStore, run_id: str, job: RunJob) -> dict[str, Any]:
    request = job.request
    root = str(getattr(request, "root", "") or "")
    source: dict[str, Any] = {
        "path": root,
        "name": Path(root).name if root else run_id,
        "kind": "folder",
        "image_output": None,
        "size_bytes": None,
        "partitions": [],
        "selected_partition": None,
        "partition_gap_lines": [],
    }
    try:
        root_path = Path(root).expanduser()
        if root and root_path.is_file():
            source["kind"] = "file"
            source["size_bytes"] = root_path.stat().st_size
    except OSError:
        pass
    outputs = job.summary.get("outputs") if isinstance(job.summary, Mapping) else None
    if not isinstance(outputs, Mapping):
        return source
    for name in IMAGE_OUTPUT_NAMES:
        if name not in outputs:
            continue
        try:
            output_path = get_output_path(store, run_id, name)
            payload = read_output_json(output_path)
        except (HTTPException, OSError, json.JSONDecodeError):
            continue
        if not isinstance(payload, Mapping):
            continue
        source["kind"] = "image"
        source["image_output"] = name
        source_path = str(payload.get("source_path") or root)
        source["path"] = source_path
        source["name"] = Path(source_path).name or source["name"]
        size = _integrity_size(payload.get("source_integrity"))
        if size is not None:
            source["size_bytes"] = size
        partitions = _normalize_partitions(payload)
        source["partitions"] = partitions
        source["selected_partition"] = next(
            (partition["number"] for partition in partitions if partition["selected"]), None
        )
        source["partition_gap_lines"] = _partition_gap_lines(payload, run_id=run_id, output_path=output_path)
        break
    return source


# --- export history ---------------------------------------------------------


def _iso_mtime(path: Path) -> str | None:
    try:
        return dt.datetime.fromtimestamp(path.stat().st_mtime, tz=dt.timezone.utc).isoformat()
    except OSError:
        return None


def _file_entry(path: Path, *, kind: str, label: str, download_url: str, status: str = "완료") -> dict[str, Any]:
    return {
        "name": path.name,
        "type": kind,
        "label": label,
        "created_at": _iso_mtime(path),
        "size": path.stat().st_size if path.is_file() else None,
        "status": status,
        "download_url": download_url,
    }


def _selection_entry(folder: Path, manifest: Mapping[str, Any], download_url: str) -> dict[str, Any]:
    listed = folder / str(manifest.get("list_file") or "")
    alone = manifest.get("list_only") is True
    entry = _file_entry(
        listed, kind=SELECTION_COMMAND, label=f"선택 항목 ({listed.suffix[1:].upper()}{'' if alone else ', 원본 파일 포함'})", download_url=download_url
    )
    name = f"{folder.name}{listed.suffix if alone else '.zip'}"
    return {**entry, "name": name, "size": entry["size"] if alone else None, "item_count": _int_or_none(manifest.get("row_count"))}


def build_export_history(store: RunJobStore, run_id: str, job: RunJob) -> list[dict[str, Any]]:
    if job.summary is None:
        return []
    base = f"/api/runs/{run_id}"
    entries: list[dict[str, Any]] = []
    try:
        report_path = default_case_report_path(store, run_id)
        for format_name, path in case_report_export_paths(report_path).items():
            if format_name == "manifest" or not path.is_file():
                continue
            entries.append(
                _file_entry(
                    path,
                    kind="case-report",
                    label="보고서의 원본 파일 목록 (XLSX)" if format_name == "xlsx" else f"보고서 ({format_name.upper()})",
                    download_url=f"{base}/case-report/file/{format_name}",
                )
            )
        bundle_zip = default_reviewer_bundle_dir_path(store, run_id).with_suffix(".zip")
        if bundle_zip.is_file():
            entry = _file_entry(
                bundle_zip, kind="reviewer-bundle", label="리뷰어 번들", download_url=f"{base}/reviewer-bundle/file"
            )
            entry["sha256"] = recorded_archive_sha256(bundle_zip)
            entries.append(entry)
        manifest = default_submission_manifest_path(store, run_id)
        if manifest.is_file():
            entries.append(
                _file_entry(
                    manifest,
                    kind="submission-manifest",
                    label="제출 매니페스트",
                    download_url=f"{base}/submission-manifest/file",
                )
            )
        package = default_run_validation_package_path(store, run_id)
        if package.is_file():
            entries.append(
                _file_entry(package, kind="validation-package", label="검증 패키지", download_url=f"{base}/validation-package/file")
            )
        workbook = default_artifact_export_path(store, run_id)
        if workbook.is_file():
            entries.append(
                _file_entry(workbook, kind="artifact-export", label=f"전체 아티팩트 ({'CSV' if workbook.suffix == '.zip' else workbook.suffix[1:].upper()})", download_url=f"{base}/artifact-export/file")
            )
    except HTTPException:
        pass
    output_dir = run_output_dir_or_none(job)
    extract_root = output_dir / "extract" if output_dir is not None else None
    if extract_root is not None and extract_root.is_dir():
        for folder in sorted(extract_root.iterdir()):
            if not folder.is_dir() or not EXTRACT_NAME_PATTERN.fullmatch(folder.name):
                continue
            archive = extract_root / f"{folder.name}.zip"
            extracted, selection = None, None
            try:
                manifest_payload = json.loads((folder / "rapidtriage-extract-manifest.json").read_text(encoding="utf-8"))
                summary = manifest_payload.get("summary") if isinstance(manifest_payload, dict) else None
                if isinstance(summary, dict):
                    extracted = _int_or_none(summary.get("extracted_count"))
                elif isinstance(manifest_payload, dict) and manifest_payload.get("command") == SELECTION_COMMAND:
                    selection = manifest_payload
            except (OSError, json.JSONDecodeError):
                pass
            if selection is not None:
                entries.append(_selection_entry(folder, selection, f"{base}/extract/{folder.name}/file"))
                continue
            entries.append(
                {
                    "name": f"{folder.name}.zip",
                    "type": "extract",
                    "label": "선택 추출",
                    "created_at": _iso_mtime(folder),
                    "size": archive.stat().st_size if archive.is_file() else None,
                    "status": "zip 준비됨" if archive.is_file() else "zip 미생성",
                    "item_count": extracted,
                    "download_url": f"{base}/extract/{folder.name}/file",
                }
            )
    entries.sort(key=lambda entry: entry.get("created_at") or "", reverse=True)
    return entries[:EXPORT_HISTORY_MAX]


BRIEFING_MAX_LINES = 20
GRADE_SEVERITY = {"A": "경고", "B": "주의", "C": "정보"}
SEVERITY_RANK = {"경고": 0, "주의": 1, "정보": 2, "정상": 3}
BRIEFING_PLACES = {
    "artifacts": ("(아티팩트)", {"collection": "artifacts"}),
    "files:candidates": ("(분석 후보 파일)", {"collection": "files"}),
    "files:inventory": ("(후보 외 파일)", {"collection": "files", "category": "inventory"}),
    "analysis": ("(추가 분석 결과)", None),
}
NO_ISSUES_TEXT = "분석 완료: 오류 없음"
NO_FLAG_SET_TEXT = "특이사항을 계산한 결과가 없음"


def build_run_briefing(store: RunJobStore, run_id: str, job: RunJob) -> dict[str, Any]:
    """접수 화면 상단 브리핑: 이미 계산된 특이사항 집계·처리 문제를 한국어 한 줄로 센다(새 파싱 없음).

    Each line is ``{severity: 경고/주의/정보/정상, text, route}``; ``route`` (``None`` on the
    "정상" line) opens the rows the line counts: ``{collection, category?, flags: [rule id]}`` for the rows of a
    특이사항 rule in the artifacts or the file list, ``{collection: "process"}`` for a run problem count.
    """
    if job.summary is None:
        return {"run_id": run_id, "completed": False, "lines": []}
    output_dir = job_output_dir(job)
    lines: list[dict[str, Any]] = []
    section, _ = tree_flags_section(output_dir)
    if section is not None:
        for rule in section["by_rule"]:
            # WHY: each line counts evidence rows the triage-flags summary already flagged.
            count = int(rule.get("count") or 0)
            if count <= 0:
                continue
            severity = GRADE_SEVERITY.get(str(rule.get("grade")), "정보")
            rows = rule["rows"]
            for name, number in rows.items():
                place, target = BRIEFING_PLACES[name]
                route = {**target, "flags": [str(rule["id"])]} if target else None
                lines.append({"severity": severity, "text": f"{rule['label']} {number}건{place if len(rows) > 1 or not target else ''}", "route": route})
    issues = build_run_issues(store, run_id)["issues"]
    # WHY: level distinguishes parser evidence errors (already counted rows) from step warnings.
    error_count = sum(1 for row in issues if row.get("level") == "error")
    warning_count = len(issues) - error_count
    if error_count:
        lines.append({"severity": "경고", "text": f"처리 오류 {error_count}건", "route": {"collection": "process"}})
    if warning_count:
        lines.append({"severity": "주의", "text": f"처리 경고 {warning_count}건", "route": {"collection": "process"}})
    if section is None:
        lines.append({"severity": "주의", "text": NO_FLAG_SET_TEXT, "route": None})
    if not lines:
        lines.append({"severity": "정상", "text": NO_ISSUES_TEXT, "route": None})
    unjudged = section.get("not_evaluated") if section is not None else None
    if unjudged:
        lines.append({"severity": "정보", "text": f"판정하지 않은 특이사항 지표 {len(unjudged)}종(입력 없음)", "route": None})
    undetermined = section.get("zone_undetermined_times") if section is not None else None
    if undetermined:
        text = f"시간대를 알 수 없어 사건 시간대 안인지 판정하지 못한 시각 {undetermined}건"
        lines.append({"severity": "정보", "text": text, "route": None})
    lines.sort(key=lambda item: SEVERITY_RANK.get(str(item["severity"]), len(SEVERITY_RANK)))
    if len(lines) > BRIEFING_MAX_LINES:
        kept = BRIEFING_MAX_LINES - 1
        lines[kept:] = [{"severity": "정보", "text": f"그 밖의 항목 {len(lines) - kept}종은 여기에 표시하지 않음", "route": None}]
    return {"run_id": run_id, "completed": True, "lines": lines}


# --- aggregate --------------------------------------------------------------


def _phrase_documents(job: RunJob, words: list[str]) -> dict[str, int]:
    """WHY: evidence: the run finds a phrase also where a line ends inside it, which the search that counts hits does not."""
    totals = (job.summary or {}).get("summary")
    counts = totals.get("matched_keyword_counts") if isinstance(totals, Mapping) else None
    if not isinstance(counts, Mapping):
        return {}
    return {word: int(counts.get(normalize_search_text(word)) or 0) for word in words if " " in word}


def build_run_dashboard(store: RunJobStore, run_id: str, job: RunJob) -> dict[str, Any]:
    mode = str(getattr(job.request, "mode", "") or "")
    profile = RUN_PROFILES.get(mode)
    words = list(profile.keywords if profile else ()) if job.request.keywords is None else list(job.request.keywords)
    return {
        "command": "run-dashboard",
        "run_id": run_id,
        "completed": job.summary is not None,
        "profile": {
            "mode": mode,
            "description": profile.description if profile else "",
            "keywords": words,
            "phrase_documents": _phrase_documents(job, words),
        },
        "evidence_source": build_evidence_source(store, run_id, job),
        "exports": build_export_history(store, run_id, job),
    }
