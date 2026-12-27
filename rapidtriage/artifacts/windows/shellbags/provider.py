"""The windows-shellbags provider over .reg exports and native user hives."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._walk import iter_evidence_paths
from ..registry import candidate_registry_hive_paths, collect_reg_export
from .bagmru import SHELLBAG_BAGMRU_PARENT_NAMES, collect_native_shellbag_hive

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
            yield from self._reg_export_rows(path)
        context = RegistryCollectionContext(root)
        for path in candidate_registry_hive_paths(root):
            if path.name.upper() not in SHELLBAG_USER_HIVES:
                continue
            yield from collect_native_shellbag_hive(path, context=context)

    def _reg_export_rows(self, path: Path) -> Iterable[ArtifactRecord]:
        """One row per exported BagMRU key; what the export says of user activity stays in its ``user_activity``."""
        row: ArtifactRecord | None = None
        for record in collect_reg_export(path):
            if record.artifact_type == "collection-error":
                yield replace(record, provider=self.name)
                continue
            if not _is_bagmru_key(str(record.details.get("key") or "")):
                continue
            if record.artifact_type == "registry-user-activity" and row is not None:
                # WHY: the export yields the activity artifact of a key right after its key row.
                row.details["user_activity"] = {name: value for name, value in record.details.items() if name not in row.details}
                continue
            if row is not None:
                yield row
            details = {**record.details, "parser": "windows-shellbags-reg-export"}
            row = ArtifactRecord(provider=self.name, artifact_type="shellbag-key", path=record.path, supported=True, details=details)
        if row is not None:
            yield row


def _is_bagmru_key(key: str) -> bool:
    parts = key.casefold().split("\\")
    return any(parent in SHELLBAG_BAGMRU_PARENT_NAMES and name == "bagmru" for parent, name in zip(parts, parts[1:]))
