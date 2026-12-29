"""Producer probes and synthetic source-backed rows for the run lifecycle contract."""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows import (
    eventlog,
    evtx_engine,
    filesystem,
    registry,
    registry_engine,
)
from rapidtriage.core.artifact_profiles import iter_artifact_output_rows
from tests.windows_artifact_fixtures import (
    build_evtx_with_checked_chunk,
    build_minimal_mft,
    build_minimal_registry_hive,
)

# (collector, artifact type that owns the engine field, provenance prefix).
FOLDER_ROWS = {
    "evtx": ("eventlog", "eventlog-file", "native_evtx_engine"),
    "registry": ("windows-registry", "registry-hive", "native_registry_engine"),
    "ntfs": ("windows-filesystem", "mft-file", "native_mft_engine"),
}
# The index has no artifact rows. The image extractor and the scanner have
# separate execution entry points, exercised in test_stage_outputs.
# WHY: the streaming row writer leaves no engine field on its rows. Its fresh, fallback,
# resumed and replayed provenance is exercised through the real collection and run stages
# in tests/test_decoder_execution_audit.py.
ENGINE_STAGES = {*FOLDER_ROWS, "collect", "e01-extract", "memscan", "textdup", "mediascan", "row-pipeline"}


def populate_input(root: Path) -> None:
    stamp = datetime(2024, 1, 1, tzinfo=timezone.utc)
    sources = {
        "Windows/System32/winevt/Logs/Example.evtx": build_evtx_with_checked_chunk(
            42, stamp, ["Fixture", "System", "example.test", "sample"]
        ),
        # WHY: unframed bytes after the last cell make the walk partial and forces a fresh decode on resume.
        "Users/sample/NTUSER.DAT": build_minimal_registry_hive(stamp, "NTUSER.DAT", []),
        "$MFT": build_minimal_mft(),
    }
    for relative, content in sources.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


@contextmanager
def unavailable_row_engines():
    """Exercise explicit fallbacks, including on hosts with the native modules installed."""
    missing = (None, "synthetic loader unavailable")
    with (
        patch.object(evtx_engine, "load_native_evtx_decoder", return_value=missing),
        patch.object(registry_engine, "load_registry_extension", return_value=missing),
    ):
        yield


@contextmanager
def observe_folder_producers():
    """Spy on decoder work, never the engine-selection or provenance getters."""
    seen = set()

    def watch(key, operation):
        def wrapped(*args, **kwargs):
            seen.add(key)
            return operation(*args, **kwargs)

        return wrapped

    with ExitStack() as stack:
        for key, owner, name in (
            ("evtx", eventlog.EvtxChunkDecoder, "decode_record"),
            ("registry", registry.NativeRegistryHive, "utf16le_strings"),
            ("ntfs", filesystem.provider, "parse_mft_record_headers"),
        ):
            stack.enter_context(patch.object(owner, name, watch(key, getattr(owner, name))))
        yield seen


def producer_rows(output: Path, engine: str):
    """File-level citations, including fields hoisted into the artifact type profile."""
    kind, row_type, _ = FOLDER_ROWS[engine]
    path = output / "artifacts" / f"rapidtriage-artifacts-{kind}.json"
    return [row for row in iter_artifact_output_rows(path) if row["artifact_type"] == row_type]


def verify_rows(test, output: Path, requested: str = "rust") -> None:
    """Read the serialized, profile-expanded file-level citations for this fixture."""
    for engine, (_, row_type, field) in FOLDER_ROWS.items():
        rows = producer_rows(output, engine)
        test.assertEqual(len(rows), 1, (engine, output, row_type))
        details = rows[0]["details"]
        if requested == "python":
            test.assertNotIn(field, details, engine)
            test.assertNotIn(f"{field}_requested", details, engine)
        else:
            test.assertEqual(details.get(field), "python", engine)
            test.assertEqual(details.get(f"{field}_requested"), requested, engine)
