"""Windows Prefetch artifact provider."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.evidence_volumes import windows_root_notes, windows_volumes
from ....core.models import ArtifactRecord
from ..._shared import hashed_source_or_refusal
from ..superfetch import collect_superfetch_databases
from .constants import (
    MAX_PREFETCH_FILE_BYTES,
    MAX_PREFETCH_REFERENCE_ROWS,
    PREFETCH_ROOT,
    PROVIDER_NAME,
)
from .mam import MAM_RUN_BUDGET
from .records import (
    build_prefetch_file_record,
    build_prefetch_invalid_content_record,
    build_prefetch_reference_record,
)
from .scca import prefetch_blob_hints


class WindowsPrefetchProvider:
    name = PROVIDER_NAME
    collector_kind = "windows-prefetch"
    description = "Windows Prefetch execution artifact inventory"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = windows_root_notes(root)
        volumes = [volume.path for volume in windows_volumes(root)]
        prefetch_roots = [folder for volume in volumes if (folder := volume.joinpath(*PREFETCH_ROOT)).is_dir()]
        if not prefetch_roots:
            return
        MAM_RUN_BUDGET.reset()
        # iterdir() raises on an unreadable folder (live C:\Windows\Prefetch without admin rights);
        # glob() would swallow the PermissionError and report a completed run with zero rows.
        entries = [
            path
            for folder in prefetch_roots
            for path in sorted(folder.iterdir(), key=lambda item: item.name.lower())
            if path.suffix.lower() == ".pf"
        ]
        for path in entries:
            if not path.is_file():
                continue
            stat_result = path.stat()
            if stat_result.st_size > MAX_PREFETCH_FILE_BYTES:
                # Real Prefetch files are a few hundred KiB: never load a huge ``.pf`` whole.
                yield build_prefetch_invalid_content_record(path, {"prefetch_size_exceeded": True}, stat_result)
                continue
            source = hashed_source_or_refusal(
                self.name, path, algorithms=("sha256",), retain=MAX_PREFETCH_FILE_BYTES + 1
            )
            if isinstance(source, ArtifactRecord):
                yield source
                continue
            blob, source_hashes = source.read(), source.hashes
            if len(blob) > MAX_PREFETCH_FILE_BYTES:
                header: dict[str, object] = {"binary_format_detected": False, "prefetch_size_exceeded": True}
            else:
                header = prefetch_blob_hints(blob)
            if not header.get("binary_format_detected"):
                yield build_prefetch_invalid_content_record(
                    path, header, stat_result, prefix=blob[:4096], source_hashes=source_hashes
                )
                continue
            all_referenced_paths = list(header.pop("referenced_paths_all", None) or header.get("referenced_paths") or [])
            reference_offsets = list(header.pop("referenced_source_offsets_all", None) or [])
            emitted_paths = all_referenced_paths[:MAX_PREFETCH_REFERENCE_ROWS]
            yield build_prefetch_file_record(
                path,
                header,
                stat_result,
                source_hashes,
                total_reference_count=len(all_referenced_paths),
                emitted_reference_count=len(emitted_paths),
            )
            for index, referenced_path in enumerate(emitted_paths):
                yield build_prefetch_reference_record(
                    path,
                    str(referenced_path),
                    index,
                    header,
                    source_hashes,
                    source_offset=reference_offsets[index] if index < len(reference_offsets) else None,
                )
        # SuperFetch/SysMain Ag*.db lives in the same directory and survives a Prefetch wipe; it is
        # collected last so the shared MAM decode budget goes to the ``.pf`` files first.
        for volume in volumes:
            yield from collect_superfetch_databases(volume)
