"""What a case report states about the run it reports on, taken only from the run's own records.

Two records are read: the run summary and the run audit (``rapidtriage-run-audit.json``). A value
neither record holds is written as unknown, never left out and never guessed.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path

from .native_engines import package_source_identity
from .report_markdown import (
    LINE_BREAK,
    markdown_code,
    markdown_table,
    markdown_text,
)
from .report_text import SOURCE_KIND_LABELS, message_text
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
    "deferred-large-source": "파일이 커서 처리할 때 계산하지 않았습니다.",
    "unavailable": "계산하지 못했습니다.",
}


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


def used_tool_version(run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None) -> object:
    """The version that analysed the evidence: from the audit, else from the run summary."""
    return tool_build(run_audit).get("version") or run_summary.get("tool_version")


def tool_facts(run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None) -> list[tuple[str, str]]:
    """Label and encoded value of each row of the tool table."""
    build = tool_build(run_audit)
    version = used_tool_version(run_summary, run_audit)
    writer = package_source_identity()
    facts = [
        ("분석 프로그램", f"Rapid {markdown_text(version)}" if version else UNKNOWN),
        ("프로그램 해시", recorded(build.get("package_source_sha256"))),
        ("Python", recorded(build.get("python_version"))),
        ("처리 엔진", _engine_text(run_audit)),
    ]
    if (writer["version"], writer["package_source_sha256"]) != (build.get("version"), build.get("package_source_sha256")):
        facts.append(("보고서 작성", f"Rapid {markdown_text(writer['version'])}{LINE_BREAK}{markdown_code(writer['package_source_sha256'])}"))
    return facts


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


def _engine_text(run_audit: Mapping[str, object] | None) -> str:
    """The engines that ran, and every one that fell back to another with the recorded reason."""
    engines = rows(tool_build(run_audit).get("native_engines"))
    if not engines:
        return UNKNOWN
    ran: dict[str, list[str]] = {}
    fallbacks = []
    for engine in engines:
        name = str(engine.get("label") or engine.get("engine") or "")
        executed = engine.get("executed")
        if executed:
            ran.setdefault(ENGINE_NAMES.get(str(executed), str(executed)), []).append(name)
        count = engine.get("executed_fallback_count")
        if isinstance(count, int) and count:
            fallbacks.append(f"{name} 엔진은 처리 중 {count}회 다른 엔진으로 바꿔 실행함")
    shown = [f"{language}: {', '.join(names)}" for language, names in ran.items()]
    return LINE_BREAK.join(markdown_text(line) for line in (*(shown or ["실행한 엔진 기록 없음"]), *fallbacks))


def engine_fallback_reasons(run_audit: Mapping[str, object] | None) -> list[str]:
    """The recorded reason of every engine that was replaced, as the engine wrote it."""
    return [
        f"{engine.get('label') or engine.get('engine')}: {message_text(engine[key])}"
        for engine in rows(tool_build(run_audit).get("native_engines"))
        for key in ("fallback_reason", "executed_fallback_reason")
        if engine.get(key)
    ]


def engine_table(run_audit: Mapping[str, object] | None) -> list[str]:
    """Every engine with what was selected, what ran and why it was replaced."""
    engines = rows(tool_build(run_audit).get("native_engines"))
    if not engines:
        return [f"처리 엔진: {UNKNOWN}"]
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
                ENGINE_NAMES.get(str(executed), recorded(executed)) if executed else "쓰지 않음",
                markdown_text("; ".join(reasons)) or "없음",
            ]
        )
    return markdown_table(("엔진", "선택", "실제 실행", "대체 사유"), table)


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
