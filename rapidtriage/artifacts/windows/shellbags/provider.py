"""The windows-shellbags provider over .reg exports and native user hives."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import replace
from pathlib import Path

from ....core.forensic_accuracy import build_accuracy_gate
from ....core.models import ArtifactRecord
from ..._walk import iter_evidence_paths
from ..registry import candidate_registry_hive_paths, collect_reg_export
from .bagmru import collect_native_shellbag_hive
from .constants import SHELLBAG_CAPABILITIES

SHELLBAG_USER_HIVES = {"NTUSER.DAT", "USRCLASS.DAT"}


class WindowsShellbagsProvider:
    collector_kind = "windows-shellbags"
    name = "windows-shellbags"
    description = "Windows ShellBags from Registry exports and native user-hive candidates"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        from ..registry import RegistryCollectionContext

        for path in sorted(iter_evidence_paths(root, "*.reg"), key=lambda item: str(item).lower()):
            if not path.is_file():
                continue
            for record in collect_reg_export(path):
                if record.artifact_type == "collection-error":
                    yield replace(record, provider=self.name)
                    continue
                key = str(record.details.get("key") or "").lower()
                if "shell\\bagmru" not in key and "shellnoroam\\bagmru" not in key:
                    continue
                details = dict(record.details)
                details["parser"] = "windows-shellbags-reg-export"
                yield ArtifactRecord(
                    provider=self.name,
                    artifact_type="shellbag-key",
                    path=record.path,
                    supported=True,
                    details=details,
                )
        context = RegistryCollectionContext(root)
        for path in candidate_registry_hive_paths(root):
            if path.name.upper() not in SHELLBAG_USER_HIVES:
                continue
            yield from collect_native_shellbag_hive(path, context=context)


def shellbag_core_accuracy_gates(details: Mapping[str, object]) -> list[dict[str, object]]:
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), Mapping) else {}
    trusted_diff = (
        details.get("shellbag_trusted_diff")
        if isinstance(details.get("shellbag_trusted_diff"), Mapping)
        else {}
    )
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"cell_offset:{details.get('cell_offset', '')}",
        f"hbin_offset:{details.get('hbin_offset', '')}",
    ]
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")

    satisfied: list[str] = []
    if details.get("bag_id_candidates") or details.get("node_id_candidates") or details.get("shellbag_section") in {"bagmru", "bags"}:
        satisfied.append("BagMRU/Bags relationship")
    relationship_profile = (
        details.get("shellbag_relationship_profile")
        if isinstance(details.get("shellbag_relationship_profile"), Mapping)
        else {}
    )
    if relationship_profile.get("relationship_hash"):
        satisfied.append("relationship lineage profile")
    if checks.get("binary_shell_item_decoding_available"):
        satisfied.append("shell item binary decoding")
    if details.get("timestamp_candidates"):
        satisfied.append("timestamp source labeling")
    if details.get("user_hive_scope") in {"ntuser", "usrclass"} or str(details.get("hive_name") or "").upper() in {"NTUSER.DAT", "USRCLASS.DAT"}:
        satisfied.append("UsrClass/NTUSER correlation")
    if checks.get("transaction_log_context_recorded") or details.get("registry_transaction_log_evidence"):
        satisfied.append("transaction log context recorded")
    if not SHELLBAG_CAPABILITIES["deleted_slack_shellbag_validation"]:
        satisfied.append("deleted/slack validation warning")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted ShellBags parser diff pass")
    return [build_accuracy_gate(15, satisfied_checks=satisfied, evidence_refs=evidence_refs)]
