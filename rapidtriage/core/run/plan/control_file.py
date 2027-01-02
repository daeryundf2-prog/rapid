"""The run control file: requests, its lock and the watcher that applies them."""

from __future__ import annotations

import contextlib
import json
import os
import socket
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path

from ...json_safe import json_default
from .catalog import (
    CONTROL_ACTIONS,
    CONTROL_ACTORS,
    CONTROL_FILE_NAME,
    CONTROL_LOCK_STALE_SECONDS,
    CONTROL_LOCK_TIMEOUT_SECONDS,
    CONTROL_POLL_SECONDS,
    CONTROL_VERSION,
    MESSAGE_CONTROL_BUSY,
    MESSAGE_CONTROL_UNREADABLE,
    REPLACE_ATTEMPTS,
    ControlFileError,
    PlanTargetError,
)
from .clock import parse_utc, utc_now

# --- control file ----------------------------------------------------------------


def control_path(output_dir: Path) -> Path:
    return Path(output_dir) / CONTROL_FILE_NAME


def read_control_requests(output_dir: Path) -> list[dict[str, object]]:
    """Requests in the control file (``[]`` when it is missing or unreadable)."""
    try:
        return read_control_requests_strict(output_dir)
    except ControlFileError:
        return []


def read_control_requests_strict(output_dir: Path) -> list[dict[str, object]]:
    """Requests in the control file: ``[]`` when it does not exist, :class:`ControlFileError` when unreadable."""
    path = control_path(output_dir)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return []
    except (OSError, UnicodeDecodeError) as exc:
        raise ControlFileError(MESSAGE_CONTROL_UNREADABLE.format(exc)) from exc
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise ControlFileError(MESSAGE_CONTROL_UNREADABLE.format(exc)) from exc
    requests = payload.get("requests") if isinstance(payload, Mapping) else None
    if not isinstance(requests, list):
        raise ControlFileError(MESSAGE_CONTROL_UNREADABLE.format("requests 목록이 없습니다"))
    previous = 0
    for index, item in enumerate(requests, 1):
        try:
            seq = int(str(item["seq"])) if isinstance(item, dict) else 0
        except (KeyError, ValueError):
            seq = 0
        if seq <= previous:
            raise ControlFileError(MESSAGE_CONTROL_UNREADABLE.format(f"{index}번째 요청의 순번이 올바르지 않습니다"))
        previous = seq
    return requests


_CONTROL_WRITE_LOCK = threading.Lock()


@contextlib.contextmanager
def control_file_lock(output_dir: Path, *, timeout: float = CONTROL_LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Cross-process lock (``O_EXCL`` lock file) around the control file's read-modify-write.

    A lock file older than ``CONTROL_LOCK_STALE_SECONDS`` (its writer died)
    is removed. Raises :class:`ControlFileError` when the lock is not
    obtained within ``timeout`` seconds.
    """
    lock_path = control_path(output_dir).with_name(CONTROL_FILE_NAME + ".lock")
    deadline = time.monotonic() + timeout
    while True:
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            break
        except FileExistsError:
            try:
                age = time.time() - lock_path.stat().st_mtime
            except OSError:
                age = 0.0
            if age > CONTROL_LOCK_STALE_SECONDS:
                with contextlib.suppress(OSError):
                    lock_path.unlink()
                continue
        except PermissionError:
            # Windows: the holder is deleting the lock file right now.
            pass
        if time.monotonic() >= deadline:
            raise ControlFileError(MESSAGE_CONTROL_BUSY)
        time.sleep(0.02)
    try:
        with contextlib.suppress(OSError):
            os.write(fd, f"{os.getpid()} {socket.gethostname()}".encode("utf-8", "replace"))
        os.close(fd)
        yield
    finally:
        with contextlib.suppress(OSError):
            lock_path.unlink()


def control_requester(request: Mapping[str, object]) -> dict[str, str]:
    """``requested_by`` of a control request: who (``by``, else the source) and, with ``by``, the source."""
    source = str(request.get("actor") or "cli")
    by = str(request.get("by") or "").strip()
    return {"actor": by, "source": source} if by else {"actor": source}


def append_control_request(
    output_dir: Path,
    action: str,
    targets: Sequence[Mapping[str, object]] = (),
    *,
    actor: str = "cli",
    by: str | None = None,
    run_id: str | None = None,
) -> dict[str, object]:
    """Append one request to ``rapidtriage-run-control.json`` (atomic replace) and return it.

    ``actor`` is where the request came from (``web``/``cli``); ``by`` names the person or
    agent the server authenticated (per-user token / ``RAPIDTRIAGE_REVIEWER``), when known.
    The read-modify-write runs under :func:`control_file_lock` (other
    processes: CLI ``run-control``, a second server). An unreadable existing
    file raises :class:`ControlFileError` instead of being rewritten, so the
    request history and its ``seq`` numbering are never reset.
    """
    if action not in CONTROL_ACTIONS:
        raise PlanTargetError(f"알 수 없는 동작입니다: {action}")
    path = control_path(output_dir)
    with _CONTROL_WRITE_LOCK, control_file_lock(output_dir):
        requests = read_control_requests_strict(output_dir)
        request = {
            "seq": int(requests[-1]["seq"]) + 1 if requests else 1,
            "action": action,
            "targets": [
                {key: str(value) for key, value in dict(target).items() if key in {"group", "task"} and value}
                for target in targets
            ],
            "actor": actor if actor in CONTROL_ACTORS else "cli",
            "host": socket.gethostname(),
            "at": utc_now(),
            **({"run_id": run_id} if run_id else {}),
            **({"by": by.strip()} if by and by.strip() else {}),
        }
        requests.append(request)
        payload = {"version": CONTROL_VERSION, "requests": requests}
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=json_default) + "\n", encoding="utf-8", errors="backslashreplace")
        for attempt in range(REPLACE_ATTEMPTS):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if attempt == REPLACE_ATTEMPTS - 1:
                    tmp.unlink(missing_ok=True)
                    raise
                time.sleep(0.05)
    return request


class RunControlWatcher:
    """Polls the control file once per second and hands new requests to ``handler``.

    Requests already in the file when the watcher starts belong to an earlier
    run in the same output directory (resume) and are not replayed. With
    ``since`` (ISO time, e.g. when the run was submitted) only requests written
    before ``since`` count as earlier: a request written after the run was
    submitted but before the watcher started (a quick "모두 취소") is applied.
    """

    def __init__(
        self,
        output_dir: Path,
        handler: Callable[[dict[str, object]], None],
        *,
        poll_seconds: float = CONTROL_POLL_SECONDS,
        since: str | None = None,
        run_id: str | None = None,
    ) -> None:
        self.output_dir = Path(output_dir)
        self._handler = handler
        self._poll_seconds = poll_seconds
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._run_id = run_id
        self._since = parse_utc(since)
        existing = read_control_requests(self.output_dir)
        self._initial_seq = int(existing[-1]["seq"]) if existing else 0
        self._last_seq = self._initial_seq if self._since is None else 0
        self._last_stamp: tuple[int, int] | None = None

    def start(self) -> None:
        # Apply requests already waiting (e.g. a cancel_all sent while the run was queued) before
        # the first stage: the loop below only polls after one interval, and a short run can end first.
        self.poll()
        self._thread = threading.Thread(target=self._loop, name="rapidtriage-run-control", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=2.0)

    def poll(self) -> None:
        """Apply any unseen requests now (also called by in-process writers)."""
        with self._lock:
            try:
                stat = control_path(self.output_dir).stat()
            except OSError:
                return
            stamp = (stat.st_mtime_ns, stat.st_size)
            if stamp == self._last_stamp:
                return
            try:
                requests = read_control_requests_strict(self.output_dir)
            except ControlFileError:
                # Unreadable right now: the stamp stays unset so the next poll reads again.
                return
            self._last_stamp = stamp
            for request in requests:
                seq = int(request.get("seq") or 0)
                if seq <= self._last_seq:
                    continue
                self._last_seq = seq
                # WHY: A clock change can put a valid request before the job’s queue timestamp.
                if self._run_id and request.get("run_id"):
                    if request["run_id"] != self._run_id:
                        continue
                elif seq <= self._initial_seq and self._since and (parse_utc(request.get("at")) or self._since) < self._since:
                    continue
                try:
                    self._handler(request)
                except Exception:  # a bad request never kills the run
                    continue

    def _loop(self) -> None:
        while not self._stop.wait(self._poll_seconds):
            self.poll()
