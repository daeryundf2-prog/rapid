"""Collector of Volatility output and memory dump files."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ...core.models import ArtifactRecord
from .._walk import iter_evidence_paths
from .constants import MEMORY_OUTPUT_SUFFIXES, PROVIDER_NAME
from .dump_record import collect_memory_dump_indicators, is_memory_dump_candidate
from .volatility import collect_volatility_output, infer_plugin


class MemoryVolatilityProvider:
    collector_kind = "memory-volatility"
    name = PROVIDER_NAME
    description = "Volatility/Volatility3 output normalization plus bounded direct memory dump indicator scanning"
    target_platform = "memory"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        yield from self.collect_files(sorted(iter_evidence_paths(root, "*"), key=lambda item: str(item).lower()))

    def collect_files(self, paths: Iterable[Path]) -> Iterable[ArtifactRecord]:
        """Records of already-walked ``paths`` (callers with their own, e.g. link-safe, walk)."""
        for path in paths:
            if not path.is_file():
                continue
            suffix = path.suffix.lower()
            if suffix in MEMORY_OUTPUT_SUFFIXES:
                plugin = infer_plugin(path)
                if plugin:
                    yield from collect_volatility_output(path, plugin=plugin)
                continue
            if is_memory_dump_candidate(path):
                yield collect_memory_dump_indicators(path)
