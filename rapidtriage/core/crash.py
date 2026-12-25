from __future__ import annotations

import datetime as dt
import errno
import json
import logging
import os
import platform
import re
import stat
import traceback
import uuid
from collections.abc import Mapping
from pathlib import Path

from .. import __version__
from . import telemetry
from .redaction import Scrubber
from .telemetry.derive import crash_component

_LOG = logging.getLogger(__name__)

DEFAULT_CRASH_DIR = Path.home() / ".rapidtriage" / "crash-reports"
# WHY: 200 reports keep the history and a burst of repeated failures while bounding the
# directory to a few megabytes.
MAX_CRASH_REPORTS = 200
_CRASH_REPORT_NAME = re.compile(r"^crash-[0-9TZ]+-[a-f0-9]{8}\.json$")
SENSITIVE_CONTEXT_TOKENS = ("token", "secret", "password", "credential", "cookie")
LOCAL_REPORT_NOTE = (
    "이 PC에만 저장되는 오류 보고서입니다. 오류 메시지와 추적 기록을 원문 그대로 담아 파일 경로나 이름이 들어 있을 수 있습니다. "
    "자동으로 전송하지 않습니다. 외부에 보낼 때는 이 파일 대신 지원 묶음을 사용하세요."
)
EXPORTED_REPORT_NOTE = (
    "내보내기용 사본입니다. 파일 경로, 사용자 이름, 이메일 주소, 토큰, IP 주소를 자동으로 지웠습니다. "
    "보내기 전에 내용을 확인하세요."
)


def crash_log_dir() -> Path:
    return Path(os.environ.get("RAPIDTRIAGE_CRASH_LOG_DIR") or DEFAULT_CRASH_DIR).expanduser().resolve()


def crash_reports(*, output_dir: Path | None = None, limit: int = MAX_CRASH_REPORTS) -> list[tuple[str, dict[str, object]]]:
    """``(crash id, report)`` of the newest ``limit`` reports that can be read."""
    directory = (output_dir or crash_log_dir()).expanduser().resolve()
    reports: list[tuple[str, dict[str, object]]] = []
    for _mtime, path in sorted(_existing_reports_by_mtime(directory), key=lambda item: item[0], reverse=True):
        if len(reports) >= limit:
            break
        try:
            reports.append((path.stem, json.loads(path.read_text(encoding="utf-8"))))
        except (OSError, json.JSONDecodeError):
            continue
    return reports


def _existing_reports_by_mtime(directory: Path) -> list[tuple[float, Path]]:
    """``(mtime, path)`` per report; one pruned between glob() and stat() is skipped, not an error."""
    found: list[tuple[float, Path]] = []
    for path in directory.glob("crash-*.json"):
        if not _CRASH_REPORT_NAME.match(path.name):
            continue
        try:
            found.append((path.stat().st_mtime, path))
        except OSError:
            continue
    return found


def scrub_crash_report(payload: Mapping[str, object], scrubber: Scrubber) -> dict[str, object]:
    """The copy of a crash report that may leave this PC."""
    return {**scrubber.payload(payload), "privacy_note": EXPORTED_REPORT_NOTE, "contains_original_text": False}


def new_crash_id() -> str:
    return f"crash-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"


def write_crash_report(
    exc: BaseException,
    *,
    crash_id: str | None = None,
    context: Mapping[str, object] | None = None,
    output_dir: Path | None = None,
) -> dict[str, object]:
    directory = (output_dir or crash_log_dir()).expanduser().resolve()
    _ensure_private_crash_dir(directory)
    crash_id = crash_id or new_crash_id()
    report_path = directory / f"{crash_id}.json"
    payload = {
        "command": "crash-report",
        "crash_id": crash_id,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "local_only": True,
        "privacy_note": LOCAL_REPORT_NOTE,
        "contains_original_text": True,
        "exception": {
            "type": type(exc).__name__,
            "message": str(exc)[:1000],
            "traceback": traceback.format_exception(type(exc), exc, exc.__traceback__)[-20:],
        },
        "runtime": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "context": sanitize_context(context or {}),
    }
    _write_private_text(report_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    _prune_crash_reports(directory, keep=report_path)
    telemetry.record(
        "crash_reported",
        {
            "error_class": type(exc).__name__,
            "component": crash_component((context or {}).get("component")),
            "app_version": __version__,
        },
    )
    return {"crash_id": crash_id, "path": str(report_path), "payload": payload}


def _ensure_private_crash_dir(directory: Path) -> None:
    # WHY: exception messages in a report can name evidence paths and people.
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "nt":
        return
    try:
        if directory.stat().st_mode & 0o077:
            os.chmod(directory, 0o700)
    except OSError as exc:
        _LOG.warning("crash report folder %s could not be made owner-only: %s", directory, exc)


def _write_private_text(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="backslashreplace") as stream:
            stream.write(text)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _prune_crash_reports(directory: Path, *, keep: Path) -> None:
    """Keep the newest ``MAX_CRASH_REPORTS`` reports, owner-only; best effort, never raises.

    One directory scan; then one unlink per surplus report and at most
    ``MAX_CRASH_REPORTS - 1`` open/fstat/fchmod calls for the reports kept.
    """
    failures: list[str] = []
    try:
        # WHY: crash ids start with a fixed-width UTC timestamp, so name order is age order.
        older = sorted(
            entry.name
            for entry in os.scandir(directory)
            if entry.name != keep.name and _CRASH_REPORT_NAME.match(entry.name) and entry.is_file(follow_symlinks=False)
        )
    except OSError as exc:
        _LOG.warning("crash report folder %s could not be pruned: %s", directory, exc)
        return
    surplus = max(0, len(older) - (MAX_CRASH_REPORTS - 1))
    for name in older[:surplus]:
        try:
            os.unlink(directory / name)
        except FileNotFoundError:
            continue
        except OSError as exc:
            failures.append(f"delete {name}: {exc}")
    if os.name != "nt":
        for name in older[surplus:]:
            try:
                _restrict_regular_file(directory / name)
            except OSError as exc:
                failures.append(f"restrict {name}: {exc}")
    if failures:
        _LOG.warning(
            "crash report folder %s: %d crash report(s) could not be pruned or made owner-only (first: %s)",
            directory,
            len(failures),
            failures[0],
        )


def _restrict_regular_file(path: Path) -> None:
    """Make ``path`` 0600 through its own descriptor: a symlink or non-regular file is left alone."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return
    except OSError as exc:
        # WHY: an evidence-path report swapped for a symlink after the scan is skipped, never chmodded through.
        if exc.errno == errno.ELOOP:
            return
        raise
    try:
        status = os.fstat(fd)
        if stat.S_ISREG(status.st_mode) and status.st_mode & 0o077:
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def sanitize_context(context: Mapping[str, object]) -> dict[str, object]:
    return {str(key): _sanitize_context_value(key, value) for key, value in context.items()}


def _sanitize_context_value(key: object, value: object, *, depth: int = 0) -> object:
    lowered = str(key).lower()
    if any(token in lowered for token in SENSITIVE_CONTEXT_TOKENS):
        return "<redacted>"
    if isinstance(value, Mapping):
        if depth >= 8:
            return "<truncated-depth>"
        items = list(value.items())[:200]
        return {str(child_key): _sanitize_context_value(child_key, child, depth=depth + 1) for child_key, child in items}
    if isinstance(value, (list, tuple)):
        if depth >= 8:
            return "<truncated-depth>"
        return [_sanitize_context_value(key, item, depth=depth + 1) for item in value[:200]]
    text = str(value)
    if len(text) > 500:
        return text[:500] + "...<truncated>"
    return value
