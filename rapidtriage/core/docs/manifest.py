"""Provider manifest rows and their summary."""

from __future__ import annotations

import datetime as dt
import os
import platform
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Protocol

from ...artifacts import all_providers, collect_cached
from .. import collection_index
from ..artifacts import UNREADABLE_PARTIAL_STATUS, checked_artifact_row
from ..collection_scope import capture_provider_decoders
from ..collection_scope import scopes as collection_scopes
from ..collector_errors import collector_error_entry
from ..input_root import InputRoot, resolve_input_root
from ..native_engines import decoder_history, package_source_identity
from .result_writer import write_result

MANIFEST_COLLECT_MAX_WORKERS = 8


class ManifestProgress(Protocol):
    """Per-provider progress sink used by ``build_manifest`` (see core/run/progress.py)."""

    def provider_running(self, kind: str) -> None: ...

    def provider_finished(self, kind: str, *, status: str, artifact_count: int, **extra: object) -> None: ...


def manifest_collect_workers(task_count: int) -> int:
    """Bounded worker count shared by the manifest and artifact stages.

    Provider collection is dominated by evidence-tree walks and file reads
    (I/O bound), so the cap is ``min(8, cpu_count)`` rather than the CPU count.
    """
    limit = min(MANIFEST_COLLECT_MAX_WORKERS, os.cpu_count() or 4)
    return max(1, min(limit, int(task_count)))


def provider_progress_key(provider: object) -> str:
    """Provider identity used by run progress (the collector kind)."""
    kind = str(getattr(provider, "collector_kind", "") or "").strip().lower()
    return kind or str(getattr(provider, "name", "") or "")


def _provider_identity(provider: object) -> dict[str, object]:
    """The fields every manifest provider row starts with."""
    return {
        "name": provider.name,
        "description": provider.description,
        "target_platform": provider.target_platform,
        "supported": provider.supported(),
    }


def manifest_summary_row(
    provider: object,
    payload: Mapping[str, object],
    *,
    output_path: Path | None = None,
) -> dict[str, object]:
    """Manifest provider row that references a per-kind artifacts output.

    Carries counts and the ``records_path`` of the JSONL row stream instead
    of an ``artifacts`` array (run-pipeline-mitigations I13).
    """
    from ..artifact_profiles import payload_record_count, resolve_records_path

    summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
    records_path = resolve_records_path(payload, output_path)
    row: dict[str, object] = {
        **_provider_identity(provider),
        "artifact_count": payload_record_count(payload),
        "artifact_type_counts": dict(summary.get("artifact_type_counts") or {}),
        "records_path": str(records_path) if records_path is not None else None,
        "artifacts_output": str(output_path) if output_path is not None else None,
    }
    status = str(summary.get("collection_status") or "")
    if status and status != "completed":
        row["collection_status"] = status
    parser_errors = payload.get("parser_errors")
    if isinstance(parser_errors, list) and parser_errors:
        row["parser_errors"] = list(parser_errors)
    return row


def build_manifest(
    root: InputRoot | Path,
    keywords: Sequence[str],
    *,
    input_kind: str | None = None,
    progress: ManifestProgress | None = None,
    artifact_payloads: Mapping[str, Mapping[str, object]] | None = None,
    artifact_outputs: Mapping[str, Path] | None = None,
    records_dir: Path | None = None,
    media_hash_profile: str | None = None,
) -> dict[str, object]:
    """Assemble provider rows, collecting providers in parallel.

    Rows keep ``all_providers()`` order. Standalone (no ``records_dir``),
    each row embeds its ``artifacts`` array; providers already collected in
    this process (``collect_cached``) are cache hits. In a run,
    ``artifact_payloads``/``artifact_outputs`` (the artifacts stage results)
    and ``records_dir`` make every row a summary that points at the per-kind
    JSONL row stream: covered kinds reuse the artifacts-stage output and
    uncovered providers are collected into ``records_dir``. A provider whose
    collect raises is isolated (``collection_status: failed-isolated``)
    instead of aborting the whole manifest.
    """
    input_root = resolve_input_root(root, kind=input_kind)
    root_path = input_root.root_path
    providers = list(all_providers())
    covered = dict(artifact_payloads or {})
    outputs = dict(artifact_outputs or {})

    # Run plan hooks (core/run/progress.RunProgress): skipped/cancelled
    # manifest-group tasks are not collected; running ones can be cancelled.
    should_run = getattr(progress, "task_should_run", None)
    task_status = getattr(progress, "task_status", None)
    cancel_checker = getattr(progress, "cancel_checker", None)
    rows_reporter = getattr(progress, "rows_reporter", None)
    message_reporter = getattr(progress, "message_reporter", None)

    def collect_summary_row(provider: object, progress_key: str) -> dict[str, object]:
        from ..artifacts import run_artifact_collection

        assert records_dir is not None
        # Providers outside the run profile are not run outputs
        # (artifacts_<kind>); keep them apart from the per-kind outputs.
        output_path = records_dir / MANIFEST_ONLY_RECORDS_DIR / f"rapidtriage-artifacts-{progress_key}.json"
        started_at = dt.datetime.now(dt.timezone.utc).isoformat()
        with capture_provider_decoders() as counts:
            payload = run_artifact_collection(
                input_root,
                kind=progress_key,
                collector_options={"media_hash_profile": media_hash_profile} if progress_key == "media-image" else None,
                records_path=output_path.with_suffix(".jsonl"),
                use_cache=False,
                check_cancel=cancel_checker(progress_key) if callable(cancel_checker) else None,
                on_rows=rows_reporter(progress_key) if callable(rows_reporter) else None,
                on_message=message_reporter(progress_key) if callable(message_reporter) else None,
            )
        payload["decoder_history"] = decoder_history(counts, started_at, package_source_identity()["package_source_sha256"])
        write_result(payload, output_path)
        row = manifest_summary_row(provider, payload, output_path=output_path)
        summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
        if summary.get("provider_stop_timeout"):
            row["provider_thread_left_running"] = str(summary.get("provider_thread") or "")
        return row

    def collect_row(provider: object) -> dict[str, object]:
        progress_key = provider_progress_key(provider)
        if progress_key in covered:
            return manifest_summary_row(provider, covered[progress_key], output_path=outputs.get(progress_key))
        if records_dir is not None and callable(should_run) and not should_run(progress_key):
            status = str(task_status(progress_key) or "skipped") if callable(task_status) else "skipped"
            return planned_out_manifest_row(provider, status)
        if progress is not None:
            progress.provider_running(progress_key)
        if records_dir is not None:
            row = collect_summary_row(provider, progress_key)
            if progress is not None:
                collection_status = str(row.get("collection_status") or "")
                status = {
                    "failed-isolated": "error",
                    "cancelled-partial": "partial",
                    UNREADABLE_PARTIAL_STATUS: "partial",
                }.get(collection_status, "completed")
                if status == "partial" and collection_status != UNREADABLE_PARTIAL_STATUS:
                    if not int(row.get("artifact_count") or 0):
                        status = "cancelled"
                stuck_thread = row.pop("provider_thread_left_running", None)
                progress.provider_finished(
                    progress_key,
                    status=status,
                    artifact_count=int(row.get("artifact_count") or 0),
                    # Only a RunProgress gets here with a stuck thread (cancel checker).
                    **({"stuck_thread": stuck_thread} if stuck_thread else {}),
                )
            return row
        row = _provider_identity(provider)
        try:
            if progress_key == "media-image" and media_hash_profile is not None:
                provider = provider.with_options(media_hash_profile=media_hash_profile)
            indexed = collection_index.index_for(root_path) is not None
            row["artifacts"] = [
                checked_artifact_row(item.to_dict(), indexed=indexed)
                for item in collect_cached(provider, root_path)
            ]
        except Exception as exc:
            row["artifacts"] = []
            row["collection_status"] = "failed-isolated"
            row["parser_errors"] = [
                collector_error_entry(exc, kind=progress_key, collector_name=str(provider.name))
            ]
            if progress is not None:
                progress.provider_finished(progress_key, status="error", artifact_count=0)
            return row
        if progress is not None:
            progress.provider_finished(progress_key, status="completed", artifact_count=len(row["artifacts"]))
        return row

    with ThreadPoolExecutor(
        max_workers=manifest_collect_workers(len(providers)),
        thread_name_prefix="rapidtriage-manifest",
        initializer=collection_scopes.set, initargs=(collection_scopes.get(),),
    ) as executor:
        # executor.map yields in submission order, keeping the manifest
        # provider order deterministic regardless of completion order.
        provider_rows = list(executor.map(collect_row, providers))
    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "root": str(input_root.root_path),
        "platform": platform.platform(),
        "keywords": list(keywords),
        "providers": provider_rows,
    }


def planned_out_manifest_row(provider: object, status: str) -> dict[str, object]:
    """Manifest row of a provider the run plan skipped or cancelled before it started (no rows)."""
    return {
        **_provider_identity(provider),
        "artifact_count": 0,
        "artifact_type_counts": {},
        "records_path": None,
        "artifacts_output": None,
        "collection_status": status if status in {"skipped", "cancelled"} else "skipped",
        "plan_status": status,
    }


# Subdirectory of artifacts/ holding rows of providers the run profile
# does not schedule (collected only for the manifest).
MANIFEST_ONLY_RECORDS_DIR = "manifest-only"

MANIFEST_SUMMARY_PROVIDER_FIELDS = ("name", "description", "target_platform", "supported")


def build_manifest_summary(manifest_payload: Mapping[str, object]) -> dict[str, object]:
    """Reduce a manifest to per-provider counts for embedding in docs.json.

    The full artifact rows stay in ``rapidtriage-manifest.json`` and
    ``artifacts/rapidtriage-artifacts-<kind>.json``; docs.json keeps only
    ``{name, description, target_platform, supported, artifact_count}`` per
    provider so the same artifact arrays are never stored twice.
    """
    providers: list[dict[str, object]] = []
    for provider in manifest_payload.get("providers") or []:
        if not isinstance(provider, Mapping):
            continue
        row = {field: provider.get(field) for field in MANIFEST_SUMMARY_PROVIDER_FIELDS}
        artifacts = provider.get("artifacts")
        if isinstance(artifacts, list):
            row["artifact_count"] = len(artifacts)
        else:
            row["artifact_count"] = int(provider.get("artifact_count") or 0)
        providers.append(row)
    summary = {
        key: manifest_payload[key]
        for key in ("generated_at", "root", "platform", "keywords")
        if key in manifest_payload
    }
    summary["providers"] = providers
    return summary
