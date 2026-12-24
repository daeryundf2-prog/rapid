"""The Rust or Python writer of streamed artifact rows."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from ..collection_scope import record_decoder_execution
from ..eventlog_channels import EVENTLOG_KIND
from ..json_safe import json_default

# WHY: only these collectors have byte-identical JSONL and profiles on both row writers
# (tests/test_artifact_row_kernels.py).
ROW_KERNEL_KINDS = frozenset(
    {
        "email",
        "recent-files",
        "windows-execution",
        "windows-filesystem",
        "windows-prefetch",
        "windows-registry",
        "windows-shellbags",
    }
)


def _native_row_kernels(collector: object, collector_kind: str) -> object:
    """Select the row writer independently for the kinds covered by byte-parity tests."""
    if collector_kind in ROW_KERNEL_KINDS:
        from ..native_accel import selected_row_kernels

        return selected_row_kernels()
    if collector_kind != EVENTLOG_KIND:
        return None
    from ...artifacts.windows.evtx_engine import native_row_kernels

    return native_row_kernels(getattr(collector, "evtx_engine", None))


class _CollectionRowKernels:
    """Use the reference path for the rest of this collection after a kernel fails."""

    def __init__(self, module: Any) -> None:
        self.module = module
        self.fallback_reason = ""
        self.used_rust = False

    def _call(self, name: str, *args: object) -> Any:
        if self.module is None:
            return None
        try:
            result = getattr(self.module, name)(*args)
        except BaseException as exc:
            # WHY: PyO3 panics bypass Exception yet must not cost artifact rows. Leave
            # process-control exceptions alone.
            if not isinstance(exc, Exception) and type(exc).__name__ != "PanicException":
                raise
            self.fallback_reason = f"{name}: {type(exc).__name__}"
            self.module = None
            return None
        # WHY: None and False are declines, part of the kernel contract: a value outside the exact
        # shapes the kernel reproduces goes to the Python reference, which writes the same bytes.
        if result is not None and result is not False:
            self.used_rust = True
        return result

    def record_execution(self) -> None:
        """Name the writers of this collection's rows in the run audit (``row-pipeline``). Declines
        stay with the selected Rust engine; only a kernel failure hands the rest to Python, with
        its reason (``mixed`` when Rust wrote rows before it)."""
        if self.used_rust or not self.fallback_reason:
            record_decoder_execution("row-pipeline", "rust")
        if self.fallback_reason:
            record_decoder_execution("row-pipeline", "python", self.fallback_reason)

    def dump_json_row(self, row, default):
        return self._call("dump_json_row", row, default)

    def profile_common(self, left, right):
        return self._call("profile_common", left, right)

    def profile_observe_details(self, templates, details, missing):
        if self.module is None:
            return False
        # WHY: Rust replaces/deletes template entries. Keeping the pre-fold state lets the
        # Python retry produce the same profile bytes.
        previous = templates.copy()
        if self._call("profile_observe_details", templates, details, missing):
            return True
        templates.clear()
        templates.update(previous)
        return False

    def profile_strip_level(self, row, level):
        if self.module is None:
            return False
        # WHY: the kernel edits the details mapping in place and replaces the envelope. Keep the
        # details object itself: the context encoder retains a reference, and the retry must
        # write the same row bytes.
        previous = row.copy()
        details = row.get("details")
        previous_details = details.copy() if type(details) is dict else None
        if self._call("profile_strip_level", row, level):
            return True
        if previous_details is not None:
            details.clear()
            details.update(previous_details)
        row.clear()
        row.update(previous)
        return False


def _dump_row(row: object) -> str:
    return json.dumps(row, ensure_ascii=False, separators=(",", ":"), default=json_default)


def _row_dumper(native: object) -> Callable[[object], str]:
    """``_dump_row``; encoded by rapidcore when available, with the same text.

    ``dump_json_row`` returns ``None`` for anything it cannot encode exactly
    (subclasses, non-str keys, lone surrogates, errors); Python encodes those.
    """
    if native is None:
        return _dump_row
    dump_json_row = native.dump_json_row  # type: ignore[attr-defined]

    def dump(row: object) -> str:
        text = dump_json_row(row, json_default)
        return _dump_row(row) if text is None else text

    return dump
