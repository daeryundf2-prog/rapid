from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence

CHILD_TIMEOUT_EXIT_CODE = 124

DEFAULT_CHILD_TIMEOUT_SECONDS = 3600
DEFAULT_CHILD_CPU_LIMIT_SECONDS = 7200
DEFAULT_CHILD_FSIZE_BYTES = 512 * 1024 * 1024 * 1024
DEFAULT_CHILD_NOFILE_LIMIT = 4096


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

        if cpu_seconds > 0:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
        if fsize_bytes > 0:
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_bytes, fsize_bytes))
        if nofile_limit > 0:
            resource.setrlimit(resource.RLIMIT_NOFILE, (nofile_limit, nofile_limit))

    return apply_limits


def _partial_output(output: str | bytes | None) -> str:
    """What a stopped tool had printed; POSIX hands it over undecoded."""
    return output.decode("utf-8", "replace") if isinstance(output, bytes) else output or ""


def run_bounded_command(
    command: Sequence[str],
    *,
    timeout_seconds: int | None = None,
    encoding: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a forensic helper tool with bounded wall time and POSIX resource limits.

    Enforced: wall-clock timeout, RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_NOFILE on
    POSIX. Not enforced: filesystem isolation, network isolation, address-space
    caps, and process-count caps — hostile-evidence handling must not be
    described as sandboxed on the strength of this runner alone.
    """
    timeout = timeout_seconds if timeout_seconds is not None else child_timeout_seconds()
    cpu_seconds = _env_int("RAPIDTRIAGE_CHILD_CPU_SECONDS", DEFAULT_CHILD_CPU_LIMIT_SECONDS)
    fsize_bytes = _env_int("RAPIDTRIAGE_CHILD_FSIZE_BYTES", DEFAULT_CHILD_FSIZE_BYTES)
    nofile_limit = _env_int("RAPIDTRIAGE_CHILD_NOFILE", DEFAULT_CHILD_NOFILE_LIMIT)
    # WHY: tools print evidence file names as stored, in any encoding; one odd byte must not end the extraction.
    kwargs: dict[str, object] = {"capture_output": True, "text": True, "errors": "replace"}
    if encoding:
        kwargs["encoding"] = encoding
    if timeout and timeout > 0:
        kwargs["timeout"] = timeout
    if os.name == "posix":
        kwargs["preexec_fn"] = _posix_limiter(cpu_seconds, fsize_bytes, nofile_limit)
    try:
        return subprocess.run(list(command), **kwargs)  # type: ignore[arg-type]
    except subprocess.TimeoutExpired as exc:
        stdout, stderr = _partial_output(exc.stdout), _partial_output(exc.stderr)
        return subprocess.CompletedProcess(
            list(command),
            CHILD_TIMEOUT_EXIT_CODE,
            stdout,
            f"{stderr}\nchild process timed out after {timeout}s".strip(),
        )
