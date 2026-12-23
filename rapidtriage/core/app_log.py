"""The app's own log file: ``<app data>/logs/rapidtriage.log``.

Only the app entry points (``rapidtriage`` / ``rapidtriage-web``) call
:func:`configure_app_logging`; library use and test suites write no log. The file
is bounded (:data:`MAX_LOG_BYTES` per file, :data:`BACKUP_COUNT` older files) and
keeps full error text, evidence paths included. It stays on this PC; the support
bundle takes a scrubbed copy (``core.redaction``).

A full disk or a file another program holds never reaches the caller: the record is
counted and the count is written with the next record that can be saved.
"""

from __future__ import annotations

import copy
import logging
import os
import sys
from collections.abc import Mapping
from pathlib import Path

from .doctor import default_app_data_dir

LOG_DIR_ENV = "RAPIDTRIAGE_LOG_DIR"
LOG_FILE_NAME = "rapidtriage.log"
MAX_LOG_BYTES = 2 * 1024 * 1024
BACKUP_COUNT = 4
MAX_RECORD_BYTES = 256 * 1024
SESSION_TOKEN_ENVS = ("RAPIDTRIAGE_AUTH_TOKEN", "RAPIDTRIAGE_TOKEN")
FAILURE_LOGGER_NAME = "rapidtriage.failures"
_FORMAT = "%(asctime)s %(levelname)s [%(process)d] %(name)s: %(message)s"
_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S%z"
_UVICORN_HANDLER = "rapidtriage-file"

_FAILURES = logging.getLogger(FAILURE_LOGGER_NAME)
_FAILURES.addHandler(logging.NullHandler())


def log_dir() -> Path:
    override = os.environ.get(LOG_DIR_ENV, "").strip()
    return Path(override).expanduser() if override else default_app_data_dir() / "logs"


def log_file_path() -> Path:
    return log_dir() / LOG_FILE_NAME


class BoundedFileHandler(logging.Handler):
    """Append records to ``path``, rotating to ``path.1`` .. ``path.<backups>``.

    The file is open only while one record is written, so several processes can share it
    and Windows lets any of them rotate it. When the rotation is refused the file grows to
    at most twice ``max_bytes`` and further records are dropped (and counted).
    """

    def __init__(self, path: str | Path, max_bytes: int = MAX_LOG_BYTES, backups: int = BACKUP_COUNT) -> None:
        super().__init__(logging.INFO)
        self.path = Path(path)
        self.max_bytes = max_bytes
        self.backups = backups
        self.dropped = 0
        self.setFormatter(logging.Formatter(_FORMAT, _DATE_FORMAT))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            text = self.format(record)
        except Exception as exc:
            text = f"{record.levelname} {record.name}: {record.msg!r} (unformattable log record: {type(exc).__name__})"
        for name in SESSION_TOKEN_ENVS:
            token = os.environ.get(name)
            if token:
                text = text.replace(token, "<token>")
        data = text.encode("utf-8", "backslashreplace")
        limit = min(MAX_RECORD_BYTES, self.max_bytes // 2)
        if len(data) > limit:
            data = data[: limit // 2] + b"\n... <truncated> ...\n" + data[-limit // 2 :]
        if self.dropped:
            data = f"({self.dropped} earlier log records could not be written)\n".encode("utf-8", "surrogatepass") + data
        try:
            self._write(data + b"\n")
        except (OSError, ValueError):
            self.dropped += 1
            return
        self.dropped = 0
        record.log_file = self.path

    def _write(self, data: bytes) -> None:
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            size = 0
        if size and size + len(data) > self.max_bytes:
            try:
                self._rotate()
            except OSError:
                if size + len(data) > 2 * self.max_bytes:
                    raise
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(self.path, flags, 0o600), "wb", buffering=0) as stream:
            stream.write(data)

    def _backup(self, number: int) -> Path:
        return self.path.with_name(f"{self.path.name}.{number}")

    def _rotate(self) -> None:
        """Move the log aside first: when that is refused no older file has been touched."""
        os.replace(self.path, self._backup(0))
        for number in reversed(range(self.backups)):
            try:
                os.replace(self._backup(number), self._backup(number + 1))
            except FileNotFoundError:
                continue


class _NotFailures(logging.Filter):
    """The console gets the Korean explanation of a failure, not its traceback."""

    def filter(self, record: logging.LogRecord) -> bool:
        return record.name != FAILURE_LOGGER_NAME


def configured_log_file() -> Path | None:
    """The log file of this process (``None``: not started through an app entry point)."""
    return next((handler.path for handler in logging.getLogger().handlers if isinstance(handler, BoundedFileHandler)), None)


def configure_app_logging() -> Path:
    """Send this process's log records to the log file; warnings also stay on the console."""
    configured = configured_log_file()
    if configured is not None:
        return configured
    path = log_file_path()
    console = logging.StreamHandler(sys.stderr)
    console.setLevel(logging.WARNING)
    console.addFilter(_NotFailures())
    root = logging.getLogger()
    root.addHandler(BoundedFileHandler(path))
    root.addHandler(console)
    logging.getLogger("rapidtriage").setLevel(logging.INFO)
    return path


def uvicorn_log_config(base: Mapping[str, object], path: Path) -> dict[str, object]:
    """uvicorn's own logging settings with server errors also going to ``path`` (access lines do not)."""
    config = copy.deepcopy(dict(base))
    config["handlers"][_UVICORN_HANDLER] = {"()": f"{__name__}.BoundedFileHandler", "path": str(path), "level": "INFO"}
    server = config["loggers"].setdefault("uvicorn.error", {"level": "INFO"})
    server["handlers"] = [*server.get("handlers", []), _UVICORN_HANDLER]
    return config


def log_failure(exc: BaseException, what: str) -> Path | None:
    """Log ``exc`` with its full traceback; the file it was written to, or ``None`` when it was not saved."""
    record = _FAILURES.makeRecord(
        _FAILURES.name, logging.ERROR, __file__, 0, "%s", (what,), (type(exc), exc, exc.__traceback__)
    )
    _FAILURES.handle(record)
    return getattr(record, "log_file", None)


def read_log_tail(max_bytes: int) -> str:
    """The last ``max_bytes`` of the log, older rotated files included, cut at a line start."""
    path = log_file_path()
    parts: list[bytes] = []
    remaining = max_bytes
    for candidate in (path, *(path.with_name(f"{path.name}.{number}") for number in range(BACKUP_COUNT + 1))):
        if remaining <= 0:
            break
        try:
            with candidate.open("rb") as stream:
                size = stream.seek(0, os.SEEK_END)
                stream.seek(max(0, size - remaining))
                data = stream.read(remaining)
        except FileNotFoundError:
            continue
        if size > remaining:
            data = data.partition(b"\n")[2]
        parts.append(data)
        remaining -= size
    return b"".join(reversed(parts)).decode("utf-8", "replace")
