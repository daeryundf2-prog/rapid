"""The windows-shellbags provider over .reg exports and native user hives."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._walk import iter_evidence_paths
from ..registry import candidate_registry_hive_paths, collect_reg_export
from .bagmru import collect_native_shellbag_hive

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
