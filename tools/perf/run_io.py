"""Instrumented full-run profile: per-stage / per-provider wall, CPU and I/O.

Wraps ``builtins.open``, ``io.open``, ``os.stat``, ``os.lstat`` and
``os.scandir`` once and attributes every call to the run stage that
``RunProgress.begin_stage`` last announced and to the provider thread
(``rapidtriage-provider-<kind>``) that made it. Reads from opened streams are
counted through a thin proxy that forwards everything to the real file object.

The run itself is ``tests.test_collect_parity.run_case`` so the same invocation
also returns the digest of every output file (timing fields normalized), which
is the byte-identity proof used after each change.

    python tools/perf/run_io.py --root <corpus tree> --output <fresh dir> --json <report.json>
"""

from __future__ import annotations

import argparse
import builtins
import io
import json
import os
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_ORIG_OPEN = builtins.open
_ORIG_IO_OPEN = io.open
_ORIG_STAT = os.stat
_ORIG_LSTAT = os.lstat
_ORIG_SCANDIR = os.scandir
_ORIG_PERF = time.perf_counter
_ORIG_PROCESS_TIME = time.process_time

PROVIDER_PREFIX = "rapidtriage-provider-"

_LOCK = threading.Lock()
_COUNTERS: dict[tuple[str, str], dict[str, int]] = {}
_CALLSITES: dict[str, int] = {}
_TRACE_CALLSITES = False
_TRACE_STACK_DEPTH = 1
_OPEN_PATHS: dict[str, int] = {}
_EVIDENCE_ROOT = ""
_STAGE = "(pre-run)"
_STAGE_TIMES: dict[str, dict[str, float]] = {}


def _bucket(stage: str, provider: str) -> dict[str, int]:
    key = (stage, provider)
    found = _COUNTERS.get(key)
    if found is None:
        found = _COUNTERS[key] = {
            "opens": 0,
            "opens_ok": 0,
            "opens_error": 0,
            "open_evidence_attempts": 0,
            "reads": 0,
            "read_bytes": 0,
            "read_chars": 0,
            "stat": 0,
            "lstat": 0,
            "scandir": 0,
            "scandir_entries": 0,
        }
    return found


def _note_callsite(kind: str) -> None:
    if not _TRACE_CALLSITES:
        return
    frame = sys._getframe(2)
    parts = []
    for _ in range(_TRACE_STACK_DEPTH):
        if frame is None:
            break
        code = frame.f_code
        parts.append(f"{code.co_filename.rsplit('/', 1)[-1]}:{code.co_name}:{frame.f_lineno}")
        frame = frame.f_back
    key = f"{kind}|{_STAGE}|{_provider_name()}|" + " <- ".join(parts)
    with _LOCK:
        _CALLSITES[key] = _CALLSITES.get(key, 0) + 1


def _provider_name() -> str:
    name = threading.current_thread().name
    if name.startswith(PROVIDER_PREFIX):
        return name[len(PROVIDER_PREFIX):]
    return "(main)" if name == "MainThread" else name


class _CountingStream:
    """Forward every attribute to the real stream; count read bytes/chars."""

    __slots__ = ("_bucket", "_lock", "_provider", "_stage", "_stream")

    def __init__(self, stream, stage: str, provider: str, bucket: dict[str, int], lock) -> None:
        object.__setattr__(self, "_stream", stream)
        object.__setattr__(self, "_stage", stage)
        object.__setattr__(self, "_provider", provider)
        object.__setattr__(self, "_bucket", bucket)
        object.__setattr__(self, "_lock", lock)

    @property
    def __class__(self):  # WHY: readers ask isinstance() about the real stream before reading bytes (collection_index checks TextIOWrapper/BufferedReader), so the proxy must report that class
        return self._stream.__class__

    def _count(self, data) -> None:
        if not data:
            return
        with self._lock:
            self._bucket["reads"] += 1
            if isinstance(data, (bytes, bytearray, memoryview)):
                self._bucket["read_bytes"] += len(data)
            else:
                self._bucket["read_chars"] += len(data)

    def read(self, *args, **kwargs):
        data = self._stream.read(*args, **kwargs)
        self._count(data)
        return data

    def readline(self, *args, **kwargs):
        data = self._stream.readline(*args, **kwargs)
        self._count(data)
        return data

    def readlines(self, *args, **kwargs):
        data = self._stream.readlines(*args, **kwargs)
        if data:
            with self._lock:
                self._bucket["reads"] += len(data)
                total = sum(len(item) for item in data)
                if isinstance(data[0], (bytes, bytearray)):
                    self._bucket["read_bytes"] += total
                else:
                    self._bucket["read_chars"] += total
        return data

    def read1(self, *args, **kwargs):
        data = self._stream.read1(*args, **kwargs)
        self._count(data)
        return data

    def readinto(self, target, *args, **kwargs):
        count = self._stream.readinto(target, *args, **kwargs)
        if count:
            with self._lock:
                self._bucket["reads"] += 1
                self._bucket["read_bytes"] += count
        return count

    def __iter__(self):
        return self

    def __next__(self):
        data = next(self._stream)
        self._count(data)
        return data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return self._stream.__exit__(*exc)

    def __getattr__(self, name):
        return getattr(self._stream, name)

    def __setattr__(self, name, value):
        setattr(self._stream, name, value)


def _wrap_open(original):
    def counted_open(file, *args, **kwargs):
        stage = _STAGE
        provider = _provider_name()
        _note_callsite("open")
        path = None
        if isinstance(file, (str, bytes, os.PathLike)):
            path = os.fspath(file)
        with _LOCK:
            bucket = _bucket(stage, provider)
            bucket["opens"] += 1
            if path is not None:
                _OPEN_PATHS[path] = _OPEN_PATHS.get(path, 0) + 1
                if _EVIDENCE_ROOT and str(path).startswith(_EVIDENCE_ROOT):
                    bucket["open_evidence_attempts"] += 1
        try:
            stream = original(file, *args, **kwargs)
        except BaseException:
            with _LOCK:
                bucket["opens_error"] += 1
            raise
        with _LOCK:
            bucket["opens_ok"] += 1
        mode = kwargs.get("mode", args[0] if args else "r")
        if "r" in str(mode) or ("+" in str(mode)):
            return _CountingStream(stream, stage, provider, bucket, _LOCK)
        return stream

    return counted_open


def _wrap_path_call(original, key: str):
    def counted(path, *args, **kwargs):
        _note_callsite(key)
        with _LOCK:
            _bucket(_STAGE, _provider_name())[key] += 1
        return original(path, *args, **kwargs)

    return counted


def _wrap_scandir(original):
    def counted(path=".", *args, **kwargs):
        _note_callsite("scandir")
        with _LOCK:
            _bucket(_STAGE, _provider_name())["scandir"] += 1
        result = original(path, *args, **kwargs)
        if isinstance(result, list):
            with _LOCK:
                _bucket(_STAGE, _provider_name())["scandir_entries"] += len(result)
        return result

    return counted


def install() -> None:
    builtins.open = _wrap_open(_ORIG_OPEN)
    io.open = _wrap_open(_ORIG_IO_OPEN)
    os.stat = _wrap_path_call(_ORIG_STAT, "stat")
    os.lstat = _wrap_path_call(_ORIG_LSTAT, "lstat")
    os.scandir = _wrap_scandir(_ORIG_SCANDIR)


def uninstall() -> None:
    builtins.open = _ORIG_OPEN
    io.open = _ORIG_IO_OPEN
    os.stat = _ORIG_STAT
    os.lstat = _ORIG_LSTAT
    os.scandir = _ORIG_SCANDIR


def _stage_report() -> dict[str, dict[str, float]]:
    report = {}
    for stage, times in _STAGE_TIMES.items():
        if "wall_start" not in times or "wall_end" not in times:
            # WHY: RunProgress.finish() sets the synthetic "completed" stage without begin_stage, so it has no read-byte or wall window to report
            continue
        report[stage] = {
            "wall_s": round(times["wall_end"] - times["wall_start"], 3),
            "cpu_s": round(times["cpu_end"] - times["cpu_start"], 3),
        }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--json", type=Path, required=True)
    parser.add_argument("--mode", default="fraud")
    parser.add_argument("--trace-callsites", action="store_true", help="count the calling file:function:line of every stat/lstat/scandir/open")
    parser.add_argument("--trace-stack", type=int, default=1, help="caller frames recorded per traced call (implies --trace-callsites)")
    args = parser.parse_args()
    root = args.root.resolve()
    output = args.output.resolve()
    if not root.is_dir():
        parser.error(f"corpus root is not a directory: {root}")
    output.mkdir(parents=True, exist_ok=True)

    global _EVIDENCE_ROOT, _TRACE_CALLSITES, _TRACE_STACK_DEPTH
    _EVIDENCE_ROOT = str(root) + os.sep
    _TRACE_STACK_DEPTH = max(1, args.trace_stack)
    _TRACE_CALLSITES = bool(args.trace_callsites or args.trace_stack > 1)

    import tests.test_collect_parity as parity
    from rapidtriage.core.run import progress as progress_module

    original_begin = progress_module.RunProgress.begin_stage
    original_complete = progress_module.RunProgress.complete_stage

    def begin_stage(self, stage):
        global _STAGE
        _STAGE = stage
        _STAGE_TIMES.setdefault(stage, {})["wall_start"] = _ORIG_PERF()
        _STAGE_TIMES[stage]["cpu_start"] = _ORIG_PROCESS_TIME()
        return original_begin(self, stage)

    def complete_stage(self, stage, details=None):
        result = original_complete(self, stage, details)
        entry = _STAGE_TIMES.setdefault(stage, {})
        entry["wall_end"] = _ORIG_PERF()
        entry["cpu_end"] = _ORIG_PROCESS_TIME()
        return result

    progress_module.RunProgress.begin_stage = begin_stage
    progress_module.RunProgress.complete_stage = complete_stage

    install()
    wall_start = _ORIG_PERF()
    cpu_start = _ORIG_PROCESS_TIME()
    exit_code = 0
    hashes = None
    error = None
    try:
        hashes = parity.run_case(root, output, "legacy", mode=args.mode)
    except BaseException as exc:
        # WHY: keep the report even when the run fails, so a failed stage still yields its open and read-byte counts
        exit_code = 1
        error = f"{type(exc).__name__}: {exc}"
        import traceback

        traceback.print_exc()
    finally:
        wall = _ORIG_PERF() - wall_start
        cpu = _ORIG_PROCESS_TIME() - cpu_start
        progress_module.RunProgress.begin_stage = original_begin
        progress_module.RunProgress.complete_stage = original_complete
        uninstall()

    report: dict[str, object] = {
        "root": str(root),
        "output": str(output),
        "mode": args.mode,
        "engine": "legacy",
        "exit_code": exit_code,
        "error": error,
        "wall_s": round(wall, 3),
        "cpu_s": round(cpu, 3),
        "evidence_root_prefix": _EVIDENCE_ROOT,
        "bundles": {
            f"{stage}|{provider}": counts
            for (stage, provider), counts in sorted(_COUNTERS.items())
        },
        "stages": _stage_report(),
        "open_paths_distinct": len(_OPEN_PATHS),
        "open_attempts_total": sum(item["opens"] for item in _COUNTERS.values()),
        "open_attempts_evidence": sum(item["open_evidence_attempts"] for item in _COUNTERS.values()),
        "open_attempts_repeat": sum(count - 1 for count in _OPEN_PATHS.values() if count > 1),
        "scandir_total": sum(item["scandir"] for item in _COUNTERS.values()),
        "stat_total": sum(item["stat"] for item in _COUNTERS.values()),
        "lstat_total": sum(item["lstat"] for item in _COUNTERS.values()),
        "read_bytes_total": sum(item["read_bytes"] for item in _COUNTERS.values()),
        "read_chars_total": sum(item["read_chars"] for item in _COUNTERS.values()),
        "output_digests": hashes,
        "callsites": dict(sorted(_CALLSITES.items(), key=lambda item: -item[1])[:2000]),
    }
    args.json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = {
        key: report[key]
        for key in (
            "wall_s",
            "cpu_s",
            "open_attempts_total",
            "open_attempts_evidence",
            "open_attempts_repeat",
            "scandir_total",
            "stat_total",
            "lstat_total",
            "read_bytes_total",
            "read_chars_total",
        )
    }
    print(json.dumps(summary, indent=2))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
