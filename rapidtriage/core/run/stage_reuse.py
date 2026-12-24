"""Reuse keys of stage outputs and the reload of a stored provider output."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import asdict
from pathlib import Path

from ...artifacts.media import (
    DERIVED_SEMANTICS_VERSION,
    MEDIA_HASH_ALGORITHMS_BY_PROFILE,
)
from ..artifact_profiles import resolve_records_path
from ..artifacts import UNREADABLE_PARTIAL_STATUS
from ..audit import compute_sha256
from ..collection_scope import current_scope
from ..docs import OFFICE_SEARCH_TEXT_VERSION
from ..mediascan_engine import build_ref
from ..rules import RuleSet
from .incremental_indexing import build_stage_reuse_binding, load_reusable_json
from .plan import MEMORY_RESIDUE_TASK

NON_REUSABLE_COLLECTION_STATUSES = frozenset(
    {"cancelled-partial", "failed-isolated", UNREADABLE_PARTIAL_STATUS}
)


def artifact_output_ref(artifact_path: Path) -> dict[str, str]:
    """Plan task ``output`` block of a per-kind artifacts output."""
    return {"path": str(artifact_path), "records_path": str(artifact_records_path(artifact_path))}


def artifact_records_path(artifact_path: Path) -> Path:
    """JSONL row stream that sits next to a per-kind ``.json`` summary."""
    return artifact_path.with_suffix(".jsonl")


def known_good_feed_sha256(path: Path) -> str | None:
    """SHA-256 of a known-good hash feed file, or ``None`` when it cannot be read."""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def _parser_versions() -> dict[str, str]:
    """Kinds whose corrected row values make the output of an older parser version not reusable."""
    from ...artifacts.cloud.constants import PARSER_VERSION as cloud
    from ...artifacts.email.constants import PARSER_VERSION as email
    from ...artifacts.email_clients.constants import PARSER_VERSION as email_clients
    from ...artifacts.email_pst.constants import ICS_PARSER_VERSION as calendar
    from ...artifacts.email_pst.constants import PARSER_VERSION as outlook
    from ...artifacts.mobile.constants import PARSER_VERSION as mobile
    from ...artifacts.windows.messenger.app_run import PARSER_VERSION as messenger

    return {
        "cloud-export": cloud,
        "email": f"{email} {outlook} {calendar}",
        "email-clients": email_clients,
        "mobile-export": mobile,
        "windows-messenger": messenger,
    }


def run_stage_reuse_bindings(
    *,
    evidence_identity: Mapping[str, object],
    input_fingerprint: str,
    mode: str,
    input_kind: str,
    artifact_kinds: Sequence[str],
    max_file_count: int,
    rule_set: RuleSet | None,
    collector_options: Mapping[str, Mapping[str, object]] | None,
    known_good: Mapping[str, object],
    extract: Mapping[str, object],
) -> dict[str, dict[str, str]]:
    """Per-stage reuse bindings (cache keys) of one run.

    Each stage's options are the run settings that change that stage's
    output; stages built from other stages' outputs (manifest, timeline,
    indicators) take the options of every input stage.
    """
    rules = (
        hashlib.sha256(
            json.dumps(asdict(rule_set), sort_keys=True, ensure_ascii=False, default=str).encode("utf-8", "backslashreplace")
        ).hexdigest()
        if rule_set is not None
        else None
    )
    options_by_kind = {str(kind): dict(value) for kind, value in (collector_options or {}).items()}
    media_options = options_by_kind.get("media-image", {})
    if media_options.get("media_hash_profile") == "full":
        # WHY: the original three-digest format had no explicit profile option.
        del media_options["media_hash_profile"]
        if not media_options:
            del options_by_kind["media-image"]
    elif media_options.get("media_hash_profile") == "evidence":
        # WHY: the first evidence profile recorded only SHA-256 under the same name.
        media_options["image_video_algorithms"] = MEDIA_HASH_ALGORITHMS_BY_PROFILE["evidence"]
        # WHY: older checkpoints reported rejected headers as metadata-only evidence.
        media_options["image_header_policy"] = "distinguish-unreadable-v2"
    common = {"mode": mode, "input_kind": input_kind, "rule_set": rules}
    docs = {**common, "max_file_count": max_file_count}
    if MEMORY_RESIDUE_TASK not in artifact_kinds:
        docs["memory_residue"] = False  # WHY: the document manifest includes memory-residue evidence counts.
    files = {**docs, "known_good": dict(known_good), "fuzzy_comparison_version": 2}
    # WHY: only checkpoints that consume document search evidence depend on its text recipe.
    office_search_semantics = {"office_search_text_version": OFFICE_SEARCH_TEXT_VERSION}
    doc_search = {**docs, **office_search_semantics}
    # WHY: media evidence field semantics are part of the media stage's checkpoint identity.
    media_semantics = {"media_semantics": DERIVED_SEMANTICS_VERSION} if "media-image" in artifact_kinds else {}
    stage_options: dict[str, Mapping[str, object]] = {
        f"artifacts-{kind}": {
            "kind": kind,
            "input_kind": input_kind,
            "rule_set": rules,
            "collector_options": options_by_kind.get(kind, {}),
            **(media_semantics if kind == "media-image" else {}),
        }
        for kind in artifact_kinds
    }
    # WHY: a resumed run must not keep the evidence rows of a parser whose values have since been corrected.
    parser_versions = {kind: version for kind, version in _parser_versions().items() if kind in artifact_kinds}
    for kind, version in parser_versions.items():
        stage_options[f"artifacts-{kind}"] = {**stage_options[f"artifacts-{kind}"], "parser_version": version}
    manifest = {
        **common, "artifact_kinds": list(artifact_kinds), "collector_options": options_by_kind, **media_semantics,
        **({"parser_versions": parser_versions} if parser_versions else {}),
    }
    downstream = {**files, "manifest": manifest, **office_search_semantics}
    stage_options.update(
        {
            "manifest": manifest,
            "docs": doc_search,
            "files": files,
            "docs-extract": {**doc_search, "extract": dict(extract)},
            "files-extract": {**files, "extract": dict(extract)},
            "timeline": downstream,
            "indicators": downstream,
        }
    )
    return {
        stage: build_stage_reuse_binding(
            evidence_identity=evidence_identity,
            input_fingerprint=input_fingerprint,
            options=options,
        )
        for stage, options in stage_options.items()
    }


def output_decoder_history(payload: Mapping[str, object]) -> list[object]:
    """Collection-level observations for the output, including any contributing delta inputs."""
    # WHY: older outputs have no per-provider record. Never infer their provenance from today's
    # engine selection.
    current = payload.get("decoder_history")
    if not isinstance(current, list):
        current = [{"executed": "unknown"}]
    inherited = payload.get("reused_decoder_history")
    return [*(inherited if isinstance(inherited, list) else []), *current]


def load_reusable_artifact_payload(
    artifact_path: Path,
    *,
    reuse_binding: Mapping[str, str] | None = None,
) -> dict[str, object] | None:
    """Reusable per-kind payload, or ``None`` when its JSONL rows are missing.

    With ``reuse_binding`` the payload must come from the same evidence and
    options; its input fingerprint may differ (evidence-delta merge), so a
    whole-output reuse also checks ``stage_reuse_binding_matches``. Another
    build may have collected the rows: the run summary names it.
    """
    payload = load_reusable_json(
        artifact_path,
        expected_command="artifacts",
        required_keys=("summary", "artifacts"),
        reuse_binding=reuse_binding,
        same_input=False,
        same_producer=False,
    )
    if payload is None:
        return None
    summary = payload.get("summary") if isinstance(payload.get("summary"), Mapping) else {}
    if summary.get("collection_status") in NON_REUSABLE_COLLECTION_STATUSES:
        # A cancelled (partial rows) or failed provider is collected again on resume.
        return None
    if payload.get("records_path") or payload.get("records_file"):
        records_path = resolve_records_path(payload, artifact_path)
        if records_path is None or not records_path.is_file():
            return None
    if payload.get("kind") == "media-image" and not restore_media_scan_builds(payload, artifact_path):
        return None
    return payload


def restore_media_scan_builds(payload: Mapping[str, object], artifact_path: Path) -> bool:
    """Resolve the checkpoint's per-image references against the producing run's audit."""
    references = payload.get("media_scan_builds")
    scope = current_scope()
    if scope is None or not isinstance(references, dict):
        return False
    audit_path = artifact_path.parent.parent / "rapidtriage-run-audit.json"
    try:
        audit = json.loads(audit_path.read_bytes())
        hashes = {row["label"]: row["sha256"] for row in audit["integrity"]["generated_outputs"]}
        records = resolve_records_path(payload, artifact_path)
        if records is None or hashes.get("artifacts-media-image-jsonl") != compute_sha256(records):
            return False
        if hashes.get("artifacts-media-image") != compute_sha256(artifact_path):
            return False
        engines = audit["provenance"]["options"]["tool_build"]["native_engines"]
        entry = next(engine for engine in engines if engine["engine"] == "mediascan")
        producers = {}
        counts = Counter(references.values())
        for group in entry["row_builds"]:
            build = dict(group)
            if build.get("engine") not in ("python", "rust") or not isinstance(build.get("fallback_reason"), str):
                return False
            count = build.pop("row_count")
            ref = build_ref(build)
            if type(count) is not int or count <= 0 or counts.get(ref) != count or ref in producers:
                return False
            producers[ref] = build
        if not all(isinstance(ref, str) and ref in producers for ref in references.values()):
            return False
    except (OSError, ValueError, TypeError, KeyError, StopIteration):
        return False
    with scope.lock:
        scope.media_scan_builds.update(producers)
    return True
