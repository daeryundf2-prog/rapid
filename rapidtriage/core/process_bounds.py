from __future__ import annotations

import contextlib
import os
import subprocess
import time
from collections.abc import Callable, Iterator, Sequence
from contextvars import ContextVar

CHILD_PROCESS_BOUNDARY_PROFILE_VERSION = "child-process-boundary-v1"
CHILD_TIMEOUT_EXIT_CODE = 124

DEFAULT_CHILD_TIMEOUT_SECONDS = 3600
DEFAULT_CHILD_CPU_LIMIT_SECONDS = 7200
DEFAULT_CHILD_FSIZE_BYTES = 512 * 1024 * 1024 * 1024
DEFAULT_CHILD_NOFILE_LIMIT = 4096
CANCEL_POLL_SECONDS = 0.5
KILLED_OUTPUT_WAIT_SECONDS = 5.0

_cancel_check: ContextVar[Callable[[], bool] | None] = ContextVar("child_cancel_check", default=None)


class ChildProcessCancelled(Exception):
    """The examiner cancelled the run while a helper tool was running; the tool was stopped."""


@contextlib.contextmanager
def cancellable_child_processes(check_cancel: Callable[[], bool]) -> Iterator[None]:
    """Stop a helper tool started inside the block (same thread) soon after ``check_cancel()`` turns true."""
    token = _cancel_check.set(check_cancel)
    try:
        yield
    finally:
        _cancel_check.reset(token)


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(0, int(raw))
    except ValueError:
        return default


def child_timeout_seconds() -> int:
    return _env_int("RAPIDTRIAGE_CHILD_TIMEOUT_SECONDS", DEFAULT_CHILD_TIMEOUT_SECONDS)


def _posix_limiter(cpu_seconds: int, fsize_bytes: int, nofile_limit: int):
    def apply_limits() -> None:
        import resource

        # WHY: setrlimit above the caller's hard limit fails, and then no evidence image tool could start.
        for kind, wanted in (
            (resource.RLIMIT_CPU, cpu_seconds),
            (resource.RLIMIT_FSIZE, fsize_bytes),
            (resource.RLIMIT_NOFILE, nofile_limit),
        ):
            if wanted > 0:
                hard = resource.getrlimit(kind)[1]
                limit = wanted if hard == resource.RLIM_INFINITY else min(wanted, hard)
                resource.setrlimit(kind, (limit, limit))

    return apply_limits


def run_bounded_command(
    command: Sequence[str],
    *,
    timeout_seconds: int | None = None,
    encoding: str = "utf-8",
) -> subprocess.CompletedProcess[str]:
    """Run a forensic helper tool with bounded wall time and POSIX resource limits.

    Enforced: wall-clock timeout, RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_NOFILE on
    POSIX. Not enforced: filesystem isolation, network isolation, address-space
    caps, and process-count caps — hostile-evidence handling must not be
    described as sandboxed on the strength of this runner alone.

    Raises :class:`ChildProcessCancelled` inside :func:`cancellable_child_processes`.
    """
    timeout = timeout_seconds if timeout_seconds is not None else child_timeout_seconds()
    # WHY: a recovery of a large evidence image is given hours of wall time; a lower CPU cap would kill it (SIGXCPU) part way.
    cpu_seconds = _env_int("RAPIDTRIAGE_CHILD_CPU_SECONDS", max(DEFAULT_CHILD_CPU_LIMIT_SECONDS, timeout or 0))
    fsize_bytes = _env_int("RAPIDTRIAGE_CHILD_FSIZE_BYTES", DEFAULT_CHILD_FSIZE_BYTES)
    nofile_limit = _env_int("RAPIDTRIAGE_CHILD_NOFILE", DEFAULT_CHILD_NOFILE_LIMIT)
    limits = {"preexec_fn": _posix_limiter(cpu_seconds, fsize_bytes, nofile_limit)} if os.name == "posix" else {}
    # WHY: the image tools print evidence file names in UTF-8; the locale default (cp949 on a Korean Windows) garbled them.
    process = subprocess.Popen(
        list(command), stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding=encoding, errors="replace", **limits
    )
    check_cancel = _cancel_check.get()
    deadline = time.monotonic() + timeout if timeout and timeout > 0 else None
    with process:
        try:
            while True:
                waits = [CANCEL_POLL_SECONDS] if check_cancel is not None else []
                if deadline is not None:
                    waits.append(max(0.0, deadline - time.monotonic()))
                try:
                    stdout, stderr = process.communicate(timeout=min(waits, default=None))
                    break
                except subprocess.TimeoutExpired:
                    if check_cancel is not None and check_cancel():
                        raise ChildProcessCancelled(
                            f"사용자가 취소해 이미지 처리 도구를 멈췄습니다: {os.path.basename(str(command[0]))}"
                        ) from None
                    if deadline is not None and time.monotonic() >= deadline:
                        stdout, stderr = _stop(process, encoding)
                        return subprocess.CompletedProcess(
                            list(command),
                            CHILD_TIMEOUT_EXIT_CODE,
                            stdout,
                            f"{stderr}\nchild process timed out after {timeout}s".strip(),
                        )
        except BaseException:
            process.kill()
            raise
    if process.returncode < 0:
        stderr = f"{stderr}\nchild process killed by signal {-process.returncode}".strip()
    return subprocess.CompletedProcess(list(command), process.returncode, stdout, stderr)


def _stop(process: subprocess.Popen[str], encoding: str) -> tuple[str, str]:
    """Kill ``process`` and return what it had printed, also when a process it started keeps the pipes open."""
    process.kill()
    try:
        return process.communicate(timeout=KILLED_OUTPUT_WAIT_SECONDS)
    except subprocess.TimeoutExpired as exc:
        return _captured_text(exc.stdout, encoding), _captured_text(exc.stderr, encoding)


def child_process_boundary_profile() -> dict[str, object]:
    posix = os.name == "posix"
    return {
        "profile_version": CHILD_PROCESS_BOUNDARY_PROFILE_VERSION,
        "platform_posix": posix,
        "enforced": {
            "wall_clock_timeout_seconds": child_timeout_seconds(),
            "timeout_exit_code": CHILD_TIMEOUT_EXIT_CODE,
            "rlimit_cpu_seconds": _env_int("RAPIDTRIAGE_CHILD_CPU_SECONDS", DEFAULT_CHILD_CPU_LIMIT_SECONDS) if posix else 0,
            "rlimit_fsize_bytes": _env_int("RAPIDTRIAGE_CHILD_FSIZE_BYTES", DEFAULT_CHILD_FSIZE_BYTES) if posix else 0,
            "rlimit_nofile": _env_int("RAPIDTRIAGE_CHILD_NOFILE", DEFAULT_CHILD_NOFILE_LIMIT) if posix else 0,
            "shell": False,
        },
        "not_enforced": {
            "filesystem_isolation": "no chroot/sandbox-exec/bwrap; child tools keep the caller's filesystem view",
            "network_isolation": "no network namespace or sandbox profile applied to child tools",
            "rlimit_as": "address-space caps are not set; forensic tools legitimately map large images",
            "rlimit_nproc": "process-count caps are not set; FUSE helpers spawn children",
            "windows_platform": not posix,
        },
        "hostile_evidence_sandboxed": False,
        "note": (
            "Bounded child execution limits runaway time/CPU/output size only. "
            "Treat evidence parsers as unsandboxed until OS-level isolation evidence exists."
        ),
        "commercial_claim_allowed": False,
    }


def _captured_text(captured: str | bytes | None, encoding: str) -> str:
    # WHY: On POSIX TimeoutExpired carries the output as bytes even for a text-mode call.
    if isinstance(captured, bytes):
        return captured.decode(encoding, errors="replace")
    return captured or ""
