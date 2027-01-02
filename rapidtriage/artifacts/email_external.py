from __future__ import annotations

import datetime as dt
import email
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping
from pathlib import Path, PureWindowsPath

from ..core.docs import write_result
from ..core.evidence_text import PLAIN_ERRORS
from ..core.link_safe_walk import lstat_is_link, report_path_conflicts
from ..core.local_paths import path_within
from ..core.mail_decoding import MAIL_POLICY, part_text
from ..core.submission import compute_hashes
from ._mbox import MESSAGE_PARSE_ERRORS, MboxReader
from ._walk import sorted_evidence_files
from .email import (
    EMAIL_FORMAT_PROFILES,
    EMAIL_REQUIRED_TOOLS_BY_FORMAT,
    EMAIL_TRUSTED_DIFF_TOOLS,
    attachment_summaries,
    message_body_parts,
    unknown_body_charsets,
)

EMAIL_EXTERNAL_PARSE_VERSION = "email-external-parser-wrapper-v3"
EMAIL_EXTERNAL_EVIDENCE_MANIFEST_VERSION = "email-external-parser-evidence-manifest-v1"
EMAIL_EXTERNAL_EXPORT_REVIEW_PROFILE_VERSION = "email-external-export-review-profile-v2"
EMAIL_EXTERNAL_REVIEW_MAX_EXPORT_BYTES = 2 * 1024 * 1024
EMAIL_EXTERNAL_REVIEW_MAX_MESSAGES = 200
EMAIL_EXTERNAL_REVIEW_BODY_PREVIEW_CHARS = 500
# Export guard rails (r2 fix M9): the tool is killed when its export grows past the cap
# (2x the container, at least 64 MiB, at most 8 GiB); free space for the cap is checked first;
# stdout/stderr go to temporary files and only a bounded tail is read back.
EMAIL_EXTERNAL_EXPORT_MAX_BYTES = 8 * 1024 * 1024 * 1024
EMAIL_EXTERNAL_EXPORT_MIN_CAP_BYTES = 64 * 1024 * 1024
EMAIL_EXTERNAL_EXPORT_SIZE_FACTOR = 2
EMAIL_EXTERNAL_FREE_SPACE_RESERVE_BYTES = 256 * 1024 * 1024
EMAIL_EXTERNAL_OUTPUT_TAIL_BYTES = 64 * 1024
EMAIL_EXTERNAL_OUTPUT_MAX_BYTES = 64 * 1024 * 1024
EMAIL_EXTERNAL_POLL_SECONDS = 1.0


class EmailExternalParserError(ValueError):
    """Raised when external email parser input is invalid."""


def _source_uses_export(source: Path, export: Path) -> bool:
    """Removing an intermediate link can break the supplied path even when both ends are outside export."""
    source = source.absolute()
    seen: set[Path] = set()
    while source not in seen:
        if path_within(str(source), str(export)):
            return True
        seen.add(source)
        for part in (*reversed(source.parents), source):
            if part.parent != part and lstat_is_link(part):
                source = part.parent / part.readlink() / source.relative_to(part)
                break
        else:
            return False
    raise EmailExternalParserError("cannot resolve the source link chain")


def run_email_external_parse(
    *,
    source_path: Path,
    output_dir: Path,
    preferred_tool: str | None = None,
    timeout_seconds: int = 300,
    overwrite: bool = False,
    tool_resolver: Callable[[str], str | None] = shutil.which,
    command_runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    source_hashes: Mapping[str, str] | None = None,
    max_export_bytes: int | None = None,
) -> dict[str, object]:
    """Run the external tool into ``output_dir/export`` and record the evidence.

    ``command_runner`` (tests) gets the ``subprocess.run`` keywords; the default runs the tool under
    :func:`run_monitored_command` (export-size cap, bounded output). ``source_hashes`` from the caller
    avoid hashing the container again.
    """
    source_entry = source_path.expanduser()
    source_path = source_entry.resolve()
    output_dir = output_dir.expanduser().resolve()
    if output_dir.exists() and any(output_dir.iterdir()) and not overwrite:
        raise EmailExternalParserError(f"email parser output directory is not empty: {output_dir}")
    if not source_path.is_file():
        raise EmailExternalParserError(f"email source not found: {source_path}")
    output_dir.mkdir(parents=True, exist_ok=True)
    suffix = source_path.suffix.lower().lstrip(".")
    if suffix not in {"pst", "ost", "msg"}:
        raise EmailExternalParserError("external parser wrapper currently targets PST/OST/MSG files")

    json_path = output_dir / "email-external-parser.json"
    markdown_path = output_dir / "email-external-parser.md"
    export_dir = output_dir / "export"
    if overwrite and (
        (export_dir.exists() and _source_uses_export(source_entry, export_dir))
        or any(report_path_conflicts(target, source_path) for target in (json_path, markdown_path))
    ):
        raise EmailExternalParserError("email parser output would remove or overwrite the source file or write through a link")

    source_header = read_email_source_header(source_path)
    source_header_profile = email_source_header_profile(suffix, source_header)
    tool_matrix = email_external_tool_availability_matrix(suffix, preferred_tool=preferred_tool, tool_resolver=tool_resolver)
    selected = select_email_external_tool(suffix, preferred_tool=preferred_tool, tool_resolver=tool_resolver)
    if overwrite and export_dir.exists():
        shutil.rmtree(export_dir)
    export_dir.mkdir(exist_ok=True)
    source_hashes = dict(source_hashes) if source_hashes and source_hashes.get("sha256") else compute_hashes(source_path)
    export_cap = int(max_export_bytes) if max_export_bytes else export_size_cap(source_path.stat().st_size)
    command: list[str] = []
    completed: subprocess.CompletedProcess[str] | None = None
    status = "blocked"
    error = ""
    limit_exceeded = ""
    free_bytes: int | None = None
    if not source_header_profile["compatible"] and not preferred_tool:
        error = str(source_header_profile["reason"])
    elif selected["available"]:
        command = build_email_external_command(str(selected["path"] or selected["tool"]), source_path, export_dir, suffix)
        free_bytes = free_space(export_dir)
        if free_bytes is not None and free_bytes < export_cap + EMAIL_EXTERNAL_FREE_SPACE_RESERVE_BYTES:
            status = "failed"
            limit_exceeded = "insufficient-free-space"
            error = f"insufficient free space: {free_bytes} bytes free, export cap {export_cap} bytes + reserve {EMAIL_EXTERNAL_FREE_SPACE_RESERVE_BYTES}"
        else:
            completed, status, limit_exceeded, error = run_export_tool(
                command, command_runner, export_dir=export_dir, export_cap=export_cap, timeout_seconds=timeout_seconds
            )
    exports = inventory_email_external_exports(export_dir)
    if status == "complete" and not exports:
        # WHY: evidence: readpst.c ``main`` returns 0 whatever it wrote, so exit code 0 without a file is no exported mailbox.
        status = "failed"
        error = "tool exited with code 0 but wrote no export file"
    export_review_profile = email_external_export_review_profile(
        source_path=source_path,
        source_hashes=source_hashes,
        suffix=suffix,
        export_dir=export_dir,
        exports=exports,
    )
    stdout = str(completed.stdout or "") if completed is not None else ""
    stderr = str(completed.stderr or "") if completed is not None else error
    execution = {
        "command": command,
        "command_argv_sha256": stable_json_sha256(command),
        "timeout_seconds": timeout_seconds,
        "returncode": completed.returncode if completed is not None else None,
        "stdout_tail": tail_text(stdout),
        "stdout_sha256": sha256_text(stdout),
        "stderr_tail": tail_text(stderr),
        "stderr_sha256": sha256_text(stderr),
        "error": error,
        "limit_exceeded": limit_exceeded,
        "max_export_bytes": export_cap,
        "export_bytes": sum(int(row.get("size_bytes") or 0) for row in exports),
        "free_bytes_before": free_bytes,
    }
    validation_checks = email_external_validation_checks(
        source_header_profile=source_header_profile,
        selected=selected,
        status=status,
        exports=exports,
        preferred_tool=preferred_tool,
    )
    evidence_manifest = email_external_evidence_manifest(
        source_path=source_path,
        suffix=suffix,
        source_hashes=source_hashes,
        selected=selected,
        tool_matrix=tool_matrix,
        execution=execution,
        exports=exports,
        export_review_profile=export_review_profile,
        status=status,
        validation_checks=validation_checks,
    )
    payload: dict[str, object] = {
        "command": "email-external-parse",
        "profile_version": EMAIL_EXTERNAL_PARSE_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": status,
        "source": {
            "path": str(source_path),
            "format": suffix,
            "hashes": source_hashes,
            "format_profile": EMAIL_FORMAT_PROFILES.get(suffix, {}),
            "header_profile": source_header_profile,
        },
        "selected_tool": selected,
        "tool_availability_matrix": tool_matrix,
        "required_tools": EMAIL_REQUIRED_TOOLS_BY_FORMAT.get(suffix, []),
        "trusted_tool_families": sorted(EMAIL_TRUSTED_DIFF_TOOLS),
        "execution": execution,
        "exports": exports,
        "export_review_profile": export_review_profile,
        "evidence_manifest": evidence_manifest,
        "validation_checks": validation_checks,
        "forensic_review": {
            "review_profile": "email_external_parser_review_profile",
            "analyst_action": "Attach this JSON, Markdown report, exported-file hashes, and a trusted parser diff before relying on PST/OST/MSG contents.",
            "source_citation": f"{source_path.name}:{source_hashes['sha256']}",
            "export_inventory_hash": evidence_manifest["export_inventory_sha256"],
            "export_review_profile_hash": export_review_profile["profile_sha256"],
            "external_validation_required": True,
        },
        "commercial_uplift_evidence": {
            "target_items": [36, 55, 81, 85, 90, 95],
            "passed_checks": [row["id"] for row in validation_checks if row["status"] == "passed"],
            "failed_or_blocked_checks": [row["id"] for row in validation_checks if row["status"] != "passed"],
            "evidence_manifest_hash": evidence_manifest["manifest_sha256"],
            "report_grade_claim": "blocked_until_trusted_diff_attached",
        },
        "summary": {
            "export_file_count": len(exports),
            "parsed_message_candidate_count": export_review_profile["message_candidate_count"],
            "attachment_candidate_count": export_review_profile["attachment_candidate_count"],
            "native_decode_attempted": bool(selected["available"]),
            "native_decode_completed": status == "complete",
            "ready_for_trusted_diff": status == "complete" and bool(exports),
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "trusted-libpff-readpst-outlook-diff-required",
            "broad-mailbox-known-answer-corpus-required",
            "deleted-item-recovery-validation-required",
        ],
        "outputs": {"json": str(json_path), "markdown": str(markdown_path), "export_dir": str(export_dir)},
    }
    write_result(payload, json_path)
    markdown_path.write_text(render_email_external_parse_markdown(payload), encoding="utf-8", errors=PLAIN_ERRORS)
    return payload


def run_export_tool(
    command: list[str],
    command_runner: Callable[..., subprocess.CompletedProcess[str]] | None,
    *,
    export_dir: Path,
    export_cap: int,
    timeout_seconds: int,
) -> tuple[subprocess.CompletedProcess[str] | None, str, str, str]:
    """Run the tool under the export-size cap: (process, status, exceeded limit, error)."""
    completed: subprocess.CompletedProcess[str] | None = None
    limit_exceeded = ""
    error = ""
    try:
        if command_runner is None:
            completed, limit_exceeded = run_monitored_command(command, timeout=timeout_seconds, watch_dir=export_dir, max_bytes=export_cap)
        else:
            completed = command_runner(command, text=True, capture_output=True, timeout=timeout_seconds, check=False)
            if directory_size(export_dir, stop_at=export_cap) > export_cap:
                limit_exceeded = "export-size-cap"
        status = "complete" if completed.returncode == 0 and not limit_exceeded else "failed"
        if limit_exceeded:
            error = f"tool stopped: {limit_exceeded} (export cap {export_cap} bytes, timeout {timeout_seconds}s)"
    except subprocess.TimeoutExpired:
        status = "failed"
        limit_exceeded = "timeout"
        error = f"tool stopped: timeout after {timeout_seconds}s"
    except Exception as exc:  # pragma: no cover - external runtime dependent
        status = "failed"
        error = str(exc)
    return completed, status, limit_exceeded, error


def export_size_cap(source_size: int) -> int:
    """Export-size cap for one container: 2x its size, at least 64 MiB, at most 8 GiB."""
    return min(EMAIL_EXTERNAL_EXPORT_MAX_BYTES, max(EMAIL_EXTERNAL_EXPORT_MIN_CAP_BYTES, EMAIL_EXTERNAL_EXPORT_SIZE_FACTOR * max(0, int(source_size))))


def free_space(path: Path) -> int | None:
    try:
        return int(shutil.disk_usage(path).free)
    except OSError:
        return None


def directory_size(path: Path, *, stop_at: int | None = None) -> int:
    """Total file size under ``path`` (stops counting once past ``stop_at``)."""
    total = 0
    stack = [path]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    stack.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False):
                    total += entry.stat(follow_symlinks=False).st_size
            except OSError:
                continue
            if stop_at is not None and total > stop_at:
                return total
    return total


def read_tail(handle, limit: int = EMAIL_EXTERNAL_OUTPUT_TAIL_BYTES) -> str:
    handle.flush()
    size = os.fstat(handle.fileno()).st_size
    handle.seek(max(0, size - limit))
    return handle.read(limit).decode("utf-8", errors="replace")


def run_monitored_command(
    command: list[str],
    *,
    timeout: float,
    watch_dir: Path,
    max_bytes: int,
    output_max_bytes: int = EMAIL_EXTERNAL_OUTPUT_MAX_BYTES,
    poll_seconds: float = EMAIL_EXTERNAL_POLL_SECONDS,
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Run ``command``; kill it on timeout, when ``watch_dir`` grows past ``max_bytes`` or its output past ``output_max_bytes``.

    Returns the completed process (stdout/stderr = bounded tails) and the limit that stopped it ("" = none).
    """
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        deadline = time.monotonic() + float(timeout)
        reason = ""
        while True:
            try:
                process.wait(timeout=poll_seconds)
                break
            except subprocess.TimeoutExpired:
                pass
            if time.monotonic() > deadline:
                reason = "timeout"
            elif directory_size(watch_dir, stop_at=max_bytes) > max_bytes:
                reason = "export-size-cap"
            elif os.fstat(out.fileno()).st_size + os.fstat(err.fileno()).st_size > output_max_bytes:
                reason = "output-size-cap"
            if reason:
                process.kill()
                process.wait()
                break
        if not reason and directory_size(watch_dir, stop_at=max_bytes) > max_bytes:
            reason = "export-size-cap"
        completed = subprocess.CompletedProcess(command, process.returncode, read_tail(out), read_tail(err))
    return completed, reason


def select_email_external_tool(
    suffix: str,
    *,
    preferred_tool: str | None,
    tool_resolver: Callable[[str], str | None],
) -> dict[str, object]:
    seen: list[str] = []
    for candidate in email_external_tool_candidates(suffix, preferred_tool):
        if not candidate or candidate in seen:
            continue
        seen.append(candidate)
        resolved = resolve_email_external_tool(candidate, tool_resolver)
        if resolved:
            return {"tool": candidate, "path": resolved, "available": True, "candidates": seen}
    return {"tool": preferred_tool or "", "path": "", "available": False, "candidates": seen}


def email_external_tool_candidates(suffix: str, preferred_tool: str | None) -> list[str]:
    candidates = [preferred_tool] if preferred_tool else []
    if suffix in {"pst", "ost"}:
        candidates.extend(["pffexport", "readpst"])
    elif suffix == "msg":
        candidates.extend(["msg-extractor", "extract_msg", "pffexport"])
    return [str(candidate) for candidate in candidates if candidate]


def resolve_email_external_tool(candidate: str, tool_resolver: Callable[[str], str | None]) -> str | None:
    expanded = os.path.expanduser(candidate)
    if os.path.sep in expanded:
        path = Path(expanded)
        if path.is_file() and os.access(path, os.X_OK):
            return str(path.resolve())
    return tool_resolver(candidate)


def email_external_tool_availability_matrix(
    suffix: str,
    *,
    preferred_tool: str | None,
    tool_resolver: Callable[[str], str | None],
) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    seen: set[str] = set()
    for candidate in email_external_tool_candidates(suffix, preferred_tool):
        if candidate in seen:
            continue
        seen.add(candidate)
        resolved = resolve_email_external_tool(candidate, tool_resolver)
        rows.append(
            {
                "tool": candidate,
                "path": resolved or "",
                "available": bool(resolved),
                "preferred": candidate == preferred_tool,
                "family": email_external_tool_family(candidate),
            }
        )
    return rows


def email_external_tool_name(tool: str) -> str:
    # WHY: evidence: shutil.which gives ``...\\pffexport.EXE`` on Windows; a name with its suffix got no -t/-o and exported to the working folder.
    return PureWindowsPath(tool).stem.lower()


def email_external_tool_family(tool: str) -> str:
    name = email_external_tool_name(tool)
    if name in {"pffexport", "pffinfo"}:
        return "libpff"
    if name == "readpst":
        return "libpst"
    if name in {"msg-extractor", "extract_msg"}:
        return "python-extract-msg"
    return "custom"


def read_email_source_header(path: Path) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(8)
    except OSError:
        return b""


def email_source_header_profile(suffix: str, header: bytes) -> dict[str, object]:
    if suffix in {"pst", "ost"}:
        compatible = header.startswith(b"!BDN")
        expected = "PST/OST !BDN header"
    elif suffix == "msg":
        compatible = header.startswith(bytes.fromhex("d0cf11e0a1b11ae1"))
        expected = "OLE Compound File header"
    else:
        compatible = False
        expected = "supported email container header"
    return {
        "compatible": compatible,
        "expected": expected,
        "observed_hex": header.hex(),
        "reason": "" if compatible else f"source header does not match {expected}",
    }


def build_email_external_command(tool: str, source_path: Path, export_dir: Path, suffix: str) -> list[str]:
    tool_name = email_external_tool_name(tool)
    if tool_name == "pffexport":
        return [tool, "-f", "all", "-t", str(export_dir / source_path.stem), str(source_path)]
    if tool_name == "readpst":
        return [tool, "-r", "-o", str(export_dir), str(source_path)]
    if tool_name in {"msg-extractor", "extract_msg"}:
        return [tool, "--out", str(export_dir), str(source_path)]
    return [tool, str(source_path), str(export_dir)]


def inventory_email_external_exports(export_dir: Path) -> list[dict[str, object]]:
    rows = []
    for path in sorted_evidence_files(export_dir):
        stat = path.stat()
        source_hashes = compute_hashes(path)
        rows.append(
            {
                "path": str(path),
                "relative_path": str(path.relative_to(export_dir)),
                "name": path.name,
                "suffix": path.suffix.lower().lstrip("."),
                "size_bytes": stat.st_size,
                "sha256": source_hashes["sha256"],
                "source_viewer_locator": {
                    "profile_version": "external-email-export-file-locator-v1",
                    "viewer": "external-email-export-file",
                    "path": str(path),
                    "relative_path": str(path.relative_to(export_dir)),
                    "sha256": source_hashes["sha256"],
                },
            }
        )
    return rows


def email_external_export_review_profile(
    *,
    source_path: Path,
    source_hashes: dict[str, str],
    suffix: str,
    export_dir: Path,
    exports: list[dict[str, object]],
) -> dict[str, object]:
    message_samples: list[dict[str, object]] = []
    message_errors: list[dict[str, object]] = []
    error_count = 0
    folder_candidates: set[str] = set()
    attachment_candidate_count = 0
    parsed_export_count = 0
    truncated_exports: list[str] = []
    for row in exports:
        path = Path(str(row["path"]))
        if path.parent != export_dir:
            folder_candidates.add(str(path.parent.relative_to(export_dir)))
        if int(row.get("size_bytes") or 0) > EMAIL_EXTERNAL_REVIEW_MAX_EXPORT_BYTES:
            truncated_exports.append(str(row.get("relative_path") or row.get("name") or path.name))
        parsed = parse_external_email_export(path, row)
        parsed_export_count += any("error_type" not in message for message in parsed)
        for message in parsed:
            if "error_type" in message:
                error_count += 1
                if len(message_errors) < EMAIL_EXTERNAL_REVIEW_MAX_MESSAGES:
                    message_errors.append(message)
                continue
            if len(message_samples) >= EMAIL_EXTERNAL_REVIEW_MAX_MESSAGES:
                continue
            attachment_candidate_count += int(message.get("attachment_count") or 0)
            message_samples.append(message)

    source_locator = {
        "profile_version": "external-email-source-locator-v1",
        "viewer": "email-external-source",
        "path": str(source_path),
        "source_format": suffix,
        "sha256": source_hashes["sha256"],
    }
    profile: dict[str, object] = {
        "profile_version": EMAIL_EXTERNAL_EXPORT_REVIEW_PROFILE_VERSION,
        "source": source_locator,
        "export_dir": str(export_dir),
        "export_file_count": len(exports),
        "parsed_export_count": parsed_export_count,
        "message_candidate_count": len(message_samples),
        "attachment_candidate_count": attachment_candidate_count,
        "folder_candidate_count": len(folder_candidates),
        "folder_candidates": sorted(folder_candidates)[:100],
        "message_samples": message_samples,
        **({"message_error_count": error_count, "message_errors": message_errors} if error_count else {}),
        "message_sample_limit": EMAIL_EXTERNAL_REVIEW_MAX_MESSAGES,
        "truncated_export_count": len(truncated_exports),
        "truncated_exports": truncated_exports[:100],
        "review_tabs": [
            "mailbox-export-inventory",
            "conversation-list",
            "message-preview",
            "attachment-inventory",
            "validation-blockers",
        ],
        "large_data_controls": {
            "max_export_parse_bytes": EMAIL_EXTERNAL_REVIEW_MAX_EXPORT_BYTES,
            "max_message_samples": EMAIL_EXTERNAL_REVIEW_MAX_MESSAGES,
            "body_preview_chars": EMAIL_EXTERNAL_REVIEW_BODY_PREVIEW_CHARS,
            "metadata_collapsed_by_default": True,
            "open_original_export_file_from_locator": True,
        },
        "validation": {
            "commercial_grade": False,
            "trusted_diff_required": True,
            "known_answer_required": True,
            "deleted_item_recovery_validated": False,
            "native_pst_ost_msg_decode_complete": False,
            "blockers": [
                "trusted-libpff-readpst-outlook-diff-required",
                "broad-mailbox-known-answer-corpus-required",
                "pst-ost-msg-native-folder-and-deleted-item-validation-required",
            ],
        },
    }
    profile["profile_sha256"] = stable_json_sha256(profile)
    return profile


def parse_external_email_export(path: Path, export_row: dict[str, object]) -> list[dict[str, object]]:
    suffix = path.suffix.lower()
    limit = EMAIL_EXTERNAL_REVIEW_MAX_EXPORT_BYTES
    try:
        with path.open("rb") as handle:
            head = handle.read(512)
            mailbox = suffix == ".mbox" or (head.startswith(b"From ") and b"\nSubject:" in head[:256])
            if not mailbox and suffix not in {".eml", ".msg"} and not re.search(rb"(?im)^(from|to|subject|date|message-id):\s+", head):
                return []
            handle.seek(0)
            data = handle.read(limit + 1)
    except OSError:
        return []
    truncated = len(data) > limit
    data = data[:limit]
    if not mailbox:
        return [external_email_message_sample(path, export_row, 1, data, truncated=truncated)]
    reader = MboxReader(io.BytesIO(data), message_limit=EMAIL_EXTERNAL_REVIEW_MAX_MESSAGES, max_bytes=len(data))
    return [
        external_email_message_sample(
            path, export_row, index, message.raw, raw_offset=message.offset,
            truncated=truncated and message.offset + message.size == len(data),
        )
        for index, message in enumerate(reader, 1)
    ]


def external_email_message_sample(
    path: Path, export_row: dict[str, object], index: int, data: bytes, *, raw_offset: int = 0, truncated: bool = False
) -> dict[str, object]:
    try:
        return _export_sample(path, export_row, index, data, raw_offset, truncated)
    except MESSAGE_PARSE_ERRORS as exc:
        return {
            "index": index,
            "relative_path": str(export_row.get("relative_path") or path.name),
            "source_offset": raw_offset,
            "error_type": type(exc).__name__,
            "reason_ko": f"{index}번째 메일을 해석하지 못했습니다. 변환된 원문을 확인하세요.",
        }


def _export_sample(
    path: Path, export_row: dict[str, object], index: int, data: bytes, raw_offset: int, truncated: bool
) -> dict[str, object]:
    message = email.message_from_bytes(data, policy=MAIL_POLICY)
    attachments = attachment_summaries(message, raw=data, raw_offset=raw_offset, truncated=truncated)
    body_preview = external_email_body_preview(message)
    headers = {
        "message_id": str(message.get("message-id", "")),
        "subject": str(message.get("subject", "")),
        "from": str(message.get("from", "")),
        "to": str(message.get("to", "")),
        "cc": str(message.get("cc", "")),
        "date": str(message.get("date", "")),
    }
    row = {
        "index": index,
        "export_path": str(path),
        "relative_path": str(export_row.get("relative_path") or path.name),
        "export_sha256": str(export_row.get("sha256") or ""),
        "headers": headers,
        **({"message_bytes_truncated": True} if truncated else {}),
        "body_preview": body_preview,
        "body_preview_sha256": sha256_text(body_preview),
        **unknown_body_charsets(message),
        "attachment_count": len(attachments),
        "attachments": attachments[:20],
        "source_viewer_locator": export_row.get("source_viewer_locator", {}),
    }
    row["row_hash"] = stable_json_sha256(row)
    return row


def external_email_body_preview(message: email.message.EmailMessage) -> str:
    # Standalone text exports can also be Markdown, enriched text or a calendar invitation.
    bodies = message_body_parts(message)
    if message.get_content_maintype() == "text" and message.get_content_disposition() != "attachment":
        bodies = (message,)
    parts: list[str] = []
    for part in bodies:
        try:
            value = part_text(part)
        except (LookupError, UnicodeDecodeError, AttributeError):
            continue
        if isinstance(value, str) and value.strip():
            parts.append(value.strip())
        if sum(len(text) for text in parts) >= EMAIL_EXTERNAL_REVIEW_BODY_PREVIEW_CHARS:
            break
    return "\n\n".join(parts)[:EMAIL_EXTERNAL_REVIEW_BODY_PREVIEW_CHARS]


def tail_text(value: str, limit: int = 4000) -> str:
    return str(value or "")[-limit:]


def sha256_text(value: str) -> str:
    return hashlib.sha256(str(value or "").encode("utf-8", errors="replace")).hexdigest()


def stable_json_sha256(value: object) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8", "backslashreplace")
    return hashlib.sha256(encoded).hexdigest()


def email_external_validation_checks(
    *,
    source_header_profile: dict[str, object],
    selected: dict[str, object],
    status: str,
    exports: list[dict[str, object]],
    preferred_tool: str | None,
) -> list[dict[str, object]]:
    return [
        {
            "id": "email_external_source_header",
            "status": "passed" if source_header_profile.get("compatible") or preferred_tool else "blocked",
            "evidence": source_header_profile.get("expected", ""),
        },
        {
            "id": "email_external_tool_available",
            "status": "passed" if selected.get("available") else "blocked",
            "evidence": selected.get("path", ""),
        },
        {
            "id": "email_external_command_completed",
            "status": "passed" if status == "complete" else status,
            "evidence": f"status={status}",
        },
        {
            "id": "email_external_export_inventory",
            "status": "passed" if exports else "blocked",
            "evidence": f"export_file_count={len(exports)}",
        },
        {
            "id": "email_external_trusted_diff_ready",
            "status": "passed" if status == "complete" and exports else "blocked",
            "evidence": "requires independent parser/client export comparison",
        },
    ]


def email_external_evidence_manifest(
    *,
    source_path: Path,
    suffix: str,
    source_hashes: dict[str, str],
    selected: dict[str, object],
    tool_matrix: list[dict[str, object]],
    execution: dict[str, object],
    exports: list[dict[str, object]],
    export_review_profile: dict[str, object],
    status: str,
    validation_checks: list[dict[str, object]],
) -> dict[str, object]:
    export_inventory_sha256 = stable_json_sha256(exports)
    manifest: dict[str, object] = {
        "manifest_version": EMAIL_EXTERNAL_EVIDENCE_MANIFEST_VERSION,
        "source_name": source_path.name,
        "source_format": suffix,
        "source_sha256": source_hashes["sha256"],
        "selected_tool": selected.get("tool", ""),
        "selected_tool_path_sha256": sha256_text(str(selected.get("path", ""))),
        "tool_availability_sha256": stable_json_sha256(tool_matrix),
        "command_argv_sha256": execution["command_argv_sha256"],
        "stdout_sha256": execution["stdout_sha256"],
        "stderr_sha256": execution["stderr_sha256"],
        "export_inventory_sha256": export_inventory_sha256,
        "export_review_profile_sha256": export_review_profile["profile_sha256"],
        "export_file_count": len(exports),
        "parsed_message_candidate_count": export_review_profile["message_candidate_count"],
        "attachment_candidate_count": export_review_profile["attachment_candidate_count"],
        "status": status,
        "validation_check_ids": [row["id"] for row in validation_checks],
        "report_grade_claim": "blocked_until_trusted_diff_attached",
    }
    manifest["manifest_sha256"] = stable_json_sha256(manifest)
    return manifest


def render_email_external_parse_markdown(payload: dict[str, object]) -> str:
    return "\n".join(
        [
            "# Email External Parser Wrapper",
            "",
            f"- Status: `{payload['status']}`",
            f"- Source: `{payload['source']['path']}`",
            f"- Format: `{payload['source']['format']}`",
            f"- Tool: `{payload['selected_tool'].get('tool', '')}` available={payload['selected_tool'].get('available')}",
            f"- Export files: `{payload['summary']['export_file_count']}`",
            f"- Evidence manifest: `{payload['evidence_manifest']['manifest_sha256']}`",
            f"- Export inventory hash: `{payload['evidence_manifest']['export_inventory_sha256']}`",
            "",
            "This wrapper records external parser evidence; report-grade claims still require trusted diff validation.",
            "",
        ]
    )
