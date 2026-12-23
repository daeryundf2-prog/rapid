"""Windows execution provider."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.evidence_volumes import windows_root_notes
from ....core.models import ArtifactRecord
from ..pca import collect_pca_text_files
from .amcache import collect_native_amcache_hives
from .bam_dam import collect_native_bam_dam_system_hives
from .constants import PROVIDER_NAME
from .powershell_history import collect_powershell_history
from .registry_export import collect_execution_reg_exports
from .shimcache import collect_native_shimcache_system_hives
from .srum_database import collect_srum_dat_inventory
from .srum_export import collect_srum_imports
from .summary import build_execution_summary
from .userassist import collect_native_userassist_ntuser_hives


class WindowsExecutionProvider:
    name = PROVIDER_NAME
    collector_kind = "windows-execution"
    description = "Windows execution artifacts from registry exports and PowerShell history"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = windows_root_notes(root)
        records = [
            *collect_execution_reg_exports(root),
            *collect_native_amcache_hives(root),
            *collect_native_shimcache_system_hives(root),
            *collect_native_bam_dam_system_hives(root),
            *collect_native_userassist_ntuser_hives(root),
            *collect_powershell_history(root),
            *collect_srum_imports(root),
            *collect_srum_dat_inventory(root),
            *collect_pca_text_files(root, self.name),
        ]
        yield from records
        summary = build_execution_summary(root, records)
        if summary is not None:
            yield summary
