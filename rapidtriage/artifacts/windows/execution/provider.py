"""Windows execution provider."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.evidence_volumes import windows_root_notes
from ....core.models import ArtifactRecord
from ..._coverage import isolated_rows, without_repeated_refusals
from ..pca import collect_pca_text_files
from .amcache import collect_native_amcache_hives
from .bam_dam import collect_native_bam_dam_system_hives
from .constants import PROVIDER_NAME
from .powershell_history import collect_powershell_history
from .registry_export import collect_execution_reg_exports
from .shimcache import collect_native_shimcache_system_hives
from .srum_database import collect_srum_dat_inventory
from .srum_export import collect_srum_imports
from .summary import ExecutionSummaryBuilder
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
        summary = ExecutionSummaryBuilder()
        for record in without_repeated_refusals(self._collect_rows(root)):
            summary.observe(record)
            yield record
        summary_record = summary.build(root)
        if summary_record is not None:
            yield summary_record

    def _collect_rows(self, root: Path) -> Iterable[ArtifactRecord]:
        for collector in (
            collect_execution_reg_exports,
            collect_native_amcache_hives,
            collect_native_shimcache_system_hives,
            collect_native_bam_dam_system_hives,
            collect_native_userassist_ntuser_hives,
            collect_powershell_history,
            lambda evidence_root: collect_srum_imports(evidence_root, self.collection_notes),
            collect_srum_dat_inventory,
            lambda evidence_root: collect_pca_text_files(evidence_root, self.name),
        ):
            yield from isolated_rows(
                self.name, root, lambda collector=collector: collector(root), subject_ko="실행 흔적 원본을"
            )
