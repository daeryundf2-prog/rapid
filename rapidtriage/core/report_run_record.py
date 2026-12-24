"""What a case report states about the run it reports on, taken only from the run's own records.

Two records are read: the run summary and the run audit (``rapidtriage-run-audit.json``). A value
neither record holds is written as unknown, never left out and never guessed.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path

from .native_engines import package_source_identity
from .report_markdown import markdown_code, markdown_table, markdown_text
from .report_text import SOURCE_KIND_LABELS, STATUS_LABELS, message_text, step_text
from .run.markdown import build_disclosure_section, build_plan_section
from .run.plan import iter_tasks
from .run_summary_file import (
    RUN_SUMMARY_NAME,
    RunSummaryFileError,
    read_run_summary_bytes,
)

RUN_AUDIT_NAME = "rapidtriage-run-audit.json"
RUN_AUDIT_HEAD_MAX_BYTES = 64 * 1024 * 1024
UNKNOWN = "알 수 없음(기록 없음)"

IMAGE_SOURCE_TYPES = {kind: SOURCE_KIND_LABELS[kind] for kind in ("e01", "raw-image", "virtual-disk", "archive-image")}
ENGINE_NAMES = {"rust": "Rust", "python": "Python", "mixed": "Rust·Python 혼용"}
HASH_STATUS_TEXT = {
    "deferred-large-source": "계산하지 않음(파일이 커서 처리 작업이 미룸)",
    "unavailable": "계산하지 못함",
}
FINISHED_STATUSES = frozenset({"completed", "reused", "ok"})


def load_run_audit(output_dir: Path) -> dict[str, object] | None:
    """The audit of the run in ``output_dir`` without its output list and per-file media hash rows;
    ``None`` when absent or unreadable.

    WHY: the output list and ``provenance.media_hash_files`` hold one entry per evidence file and can
    reach hundreds of megabytes, so reading stops at the output list and skips the media rows (the
    writer indents the top level by two spaces, provenance members by four)."""
    head: list[str] = []
    size = 0
    skipping_media_rows = False
    try:
        with (output_dir / RUN_AUDIT_NAME).open(encoding="utf-8") as handle:
            for line in handle:
                if skipping_media_rows:
                    skipping_media_rows = line.rstrip() not in ("    ],", "    ]")
                    continue
                if line.startswith('    "media_hash_files": '):
                    skipping_media_rows = line.rstrip().endswith("[")
                    continue
                if line.startswith('  "integrity":'):
                    head.append('  "integrity": {}\n}')
                    break
                size += len(line)
                if size > RUN_AUDIT_HEAD_MAX_BYTES:
                    return None
                head.append(line)
        payload = json.loads("".join(head))
    except (OSError, ValueError, RecursionError):
        return None
    return payload if isinstance(payload, dict) and payload.get("command") == "run" else None


def load_run_records(summary_path: Path) -> tuple[dict[str, object], dict[str, object] | None]:
    """The run summary at ``summary_path`` and the audit beside it (``ValueError`` when it is no run summary)."""
    try:
        summary = json.loads(read_run_summary_bytes(summary_path))
    except (RunSummaryFileError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"실행 요약을 읽을 수 없습니다: {summary_path} ({exc})") from exc
    if not isinstance(summary, dict) or summary.get("command") != "run":
        raise ValueError(f"실행 요약({RUN_SUMMARY_NAME})이 아닙니다: {summary_path}")
    return summary, load_run_audit(summary_path.parent)


def run_record_sections(
    run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None, *, number: str
) -> list[str]:
    """Tool, source, limits and incomplete steps of the run as ``### {number}.N`` sections."""
    return [
        "",
        f"### {number}.1 도구·엔진·원본 기록",
        "",
        *tool_identity_lines(run_summary, run_audit),
        *source_identity_lines(run_summary, run_audit),
        *timezone_lines(run_summary),
        "",
        *engine_lines(run_audit),
        "",
        f"### {number}.2 상한·절단과 처리 한계",
        "",
        *limit_lines(run_summary),
        "",
        f"### {number}.3 실패·일부 완료·건너뛴 단계",
        "",
        *incomplete_step_lines(run_summary),
        "",
    ]


def used_tool_version(run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None) -> object:
    """The version that analysed the evidence: from the audit, else from the run summary."""
    return tool_build(run_audit).get("version") or run_summary.get("tool_version")


def tool_identity_lines(run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None) -> list[str]:
    build = tool_build(run_audit)
    version = used_tool_version(run_summary, run_audit)
    writer = package_source_identity()
    lines = []
    if run_audit is None:
        lines.append(
            f"- 실행 감사 기록({markdown_code(RUN_AUDIT_NAME)})이 없거나 읽을 수 없어 분석에 쓴 {'도구의 소스 해시' if version else '도구 버전'}·엔진·원본 해시를 확인하지 못함. "
            "원래 처리 작업 폴더에서 보고서를 다시 생성하면 기록된 값이 들어감"
        )
    return [
        *lines,
        f"- 분석에 쓴 Rapid 버전: {recorded(version)}",
        f"- 분석에 쓴 Rapid 소스 해시(SHA-256): {recorded(build.get('package_source_sha256'))}",
        f"- 분석에 쓴 Python 버전: {recorded(build.get('python_version'))}",
        f"- 이 보고서를 만든 Rapid 버전: {recorded(writer['version'])}, "
        f"소스 해시(SHA-256): {recorded(writer['package_source_sha256'])}",
    ]


def source_image_hashes(
    run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None
) -> list[tuple[object, object]]:
    """``(path, SHA-256)`` of every source image file on record; a :data:`HASH_STATUS_TEXT` or ``None`` when not hashed."""
    provenance = mapping(run_audit.get("provenance")) if run_audit else {}
    hashed = [
        (item.get("path"), item.get("sha256"))
        for item in rows(provenance.get("input_files"))
        if item.get("label") == "image-source" and item.get("sha256")
    ]
    known = {str(path).casefold() for path, _digest in hashed}
    integrity = mapping(run_summary.get("source")).get("source_integrity")
    for part in rows(integrity if isinstance(integrity, list) else [integrity]):
        if str(part.get("path")).casefold() not in known:
            hashed.append((part.get("path"), part.get("sha256") or HASH_STATUS_TEXT.get(str(part.get("hash_status")))))
    recorded_image = mapping(mapping(provenance.get("options")).get("source_image"))
    if recorded_image:
        hashed.append((recorded_image.get("path"), recorded_image.get("sha256")))
    return hashed


def source_identity_lines(run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None) -> list[str]:
    source = mapping(run_summary.get("source"))
    provenance = mapping(run_audit.get("provenance")) if run_audit else {}
    kind = str(source.get("type") or "")
    lines = [
        f"- 분석 입력 종류: {SOURCE_KIND_LABELS.get(kind) or recorded(kind)}",
        f"- 분석 입력 경로: {recorded(source.get('source_path') or run_summary.get('root'))}",
    ]
    hashed = source_image_hashes(run_summary, run_audit)
    for path, digest in hashed:
        lines.append(
            f"- 원본 이미지 SHA-256 ({recorded(path)}): {digest if digest in HASH_STATUS_TEXT.values() else recorded(digest)}"
        )
    if hashed:
        lines.append(
            "- 위 값은 표시된 파일 하나하나의 해시임. 표시되지 않은 분할 이미지 조각과 E01 내부에 저장된 취득 해시는 이 기록에 없음"
        )
        return lines
    lines.append(f"- 원본 이미지 SHA-256: {UNKNOWN}")
    inventory = mapping(provenance.get("input_root"))
    if inventory.get("inventory_sha256"):
        cut = " 파일이 많아 목록 일부만 포함됨." if inventory.get("inventory_truncated") else ""
        lines.append(
            f"- 입력 폴더 목록 해시(SHA-256): {recorded(inventory.get('inventory_sha256'))} "
            f"— 경로·크기·수정 시각 목록의 해시이며 파일 내용의 해시가 아님.{cut}"
        )
    else:
        lines.append(f"- 입력 폴더 목록 해시: {UNKNOWN}")
    return lines


def timezone_lines(run_summary: Mapping[str, object]) -> list[str]:
    zone = mapping(mapping(run_summary.get("disclosures")).get("timezone"))
    evidence = mapping(zone.get("evidence_timezone"))
    name = evidence.get("name") or evidence.get("label")
    return [
        "- 보고서 시간대: 보고서 생성 시각과 파일 수정 시각은 `UTC`로 적음. 한국 표준시는 `UTC+09:00`임",
        f"- 증거 시스템 시간대: {recorded(name)}",
    ]


def engine_lines(run_audit: Mapping[str, object] | None) -> list[str]:
    engines = rows(tool_build(run_audit).get("native_engines"))
    if not engines:
        return [f"- 처리 엔진과 대체 실행: {UNKNOWN}"]
    table = []
    for engine in engines:
        recorded_reasons = (engine.get(key) for key in ("fallback_reason", "executed_fallback_reason"))
        reasons = [message_text(reason) for reason in dict.fromkeys(filter(None, recorded_reasons))]
        count = engine.get("executed_fallback_count")
        if isinstance(count, int) and count:
            reasons.append(f"실행 중 대체 {count}회")
        executed = engine.get("executed")
        selected = engine.get("selected") or engine.get("active")
        table.append(
            [
                markdown_text(engine.get("label") or engine.get("engine") or UNKNOWN),
                ENGINE_NAMES.get(str(selected), recorded(selected)),
                ENGINE_NAMES.get(str(executed), recorded(executed)) if executed else "실행 기록 없음",
                markdown_code("; ".join(reasons)) if reasons else "없음",
            ]
        )
    return markdown_table(("엔진", "선택", "실제 실행", "대체 사유"), table)


def limit_lines(run_summary: Mapping[str, object]) -> list[str]:
    caps = mapping(run_summary.get("resource_caps"))
    lines = []
    for key, label, unit in (
        ("max_extract_size_bytes", "추출 크기 상한", "바이트"),
        ("max_file_count", "추출 파일 수 상한", "개"),
        ("memory_cap_bytes", "메모리 상한", "바이트"),
    ):
        value = caps.get(key)
        if not isinstance(value, int):
            lines.append(f"- {label}: {UNKNOWN}")
        else:
            lines.append(f"- {label}: " + (f"`{value:,}` {unit}" if value else "없음"))
    disclosures = run_summary.get("disclosures")
    if isinstance(disclosures, Mapping):
        lines += ["", *_subsection(build_disclosure_section(disclosures))]
    else:
        lines.append(f"- 상한·절단 적용 여부: {UNKNOWN}. 결과가 전수라고 볼 수 없음")
    plan = build_plan_section(run_summary.get("plan"))
    if plan:
        lines += ["", *_subsection(plan)]
    return lines


def _subsection(section: str) -> list[str]:
    title, *body = section.strip("\n").split("\n")
    return [f"**{title.removeprefix('## ')}**", *body]


def incomplete_step_lines(run_summary: Mapping[str, object]) -> list[str]:
    steps = rows(run_summary.get("steps"))
    if not steps:
        return [f"- 단계별 상태: {UNKNOWN}"]
    reasons = _plan_reasons(run_summary)
    table = [
        [
            step_text(step["name"]) if step.get("name") else UNKNOWN,
            _incomplete_status(step),
            markdown_code(count) if isinstance(count := step.get("parser_error_count"), int) else "-",
            markdown_code(count) if isinstance(count := step.get("artifact_count"), int) else "-",
            _step_reason(step, reasons),
        ]
        for step in incomplete_steps(steps)
    ]
    if not table:
        return ["- 기록된 모든 단계가 경고 없이 끝남"]
    return markdown_table(("단계", "상태", "파서 오류 수", "저장된 행", "사유"), table)


def incomplete_steps(steps: Sequence[Mapping[str, object]]) -> list[Mapping[str, object]]:
    """Steps that did not finish, or finished with a warning that rows may be missing."""
    return [
        step
        for step in steps
        if str(step.get("status") or "") not in FINISHED_STATUSES
        or str(step.get("warning_level") or "") in {"warning", "error"}
        or step.get("parser_error_count")
    ]


def _incomplete_status(step: Mapping[str, object]) -> str:
    status = str(step.get("status") or "")
    text = STATUS_LABELS.get(status) or recorded(status)
    return f"{text}(경고 있음)" if status in FINISHED_STATUSES else text


def _step_reason(step: Mapping[str, object], plan_reasons: Mapping[str, str]) -> str:
    messages = step.get("warning_messages")
    shown = [str(item) for item in messages if item] if isinstance(messages, list) else []
    if not shown:
        name = str(step.get("name") or "")
        fallback = step.get("plan_reason") or step.get("disabled_reason") or plan_reasons.get(name.removeprefix("artifacts-"))
        shown = [str(fallback)] if fallback else []
    return markdown_text(" / ".join(message_text(item, step=step.get("name")) for item in shown)) if shown else UNKNOWN


def _plan_reasons(run_summary: Mapping[str, object]) -> dict[str, str]:
    plan = run_summary.get("plan")
    if not isinstance(plan, Mapping):
        return {}
    return {str(task.get("id")): str(task["reason"]) for task in iter_tasks(plan) if task.get("reason")}


def tool_build(run_audit: Mapping[str, object] | None) -> Mapping[str, object]:
    provenance = mapping(run_audit.get("provenance")) if run_audit else {}
    return mapping(mapping(provenance.get("options")).get("tool_build"))


def recorded(value: object) -> str:
    """``value`` verbatim as code, or the unknown marker."""
    return markdown_code(value) if value not in (None, "") else UNKNOWN


def mapping(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def rows(value: object) -> list[Mapping[str, object]]:
    return list(_mappings(value)) if isinstance(value, list) else []


def _mappings(value: Sequence[object]) -> Iterator[Mapping[str, object]]:
    for item in value:
        if isinstance(item, Mapping):
            yield item
