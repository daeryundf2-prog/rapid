"""Windows Prefetch artifact provider."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.evidence_volumes import windows_root_notes, windows_volumes
from ....core.models import ArtifactRecord
from ....core.unread_evidence import note_damaged_start
from ..._coverage import cut_source_rows, isolated_rows, unreadable_path_record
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
        volumes = [
            volume.path for volume in windows_volumes(root) if volume.path.joinpath(*PREFETCH_ROOT).is_dir()
        ]
        MAM_RUN_BUDGET.reset()
        readable: list[Path] = []
        entries: list[Path] = []
        refusals: list[ArtifactRecord] = []
        for volume in volumes:
            folder = volume.joinpath(*PREFETCH_ROOT)
            try:
                # iterdir() raises on an unreadable folder (live C:\Windows\Prefetch without admin rights);
                # glob() would swallow the PermissionError and report a completed run with zero rows.
                files = sorted(folder.iterdir(), key=lambda item: item.name.lower())
            except OSError as exc:
                if len(volumes) == 1:
                    raise
                refusals.append(unreadable_path_record(self.name, folder, exc, subject_ko="프리패치 폴더를"))
                continue
            readable.append(volume)
            entries.extend(path for path in files if path.suffix.lower() == ".pf")
        yield from refusals
        for path in entries:
            yield from isolated_rows(
                self.name, path, lambda path=path: self._file_records(path), subject_ko="프리패치 파일을"
            )
        # SuperFetch/SysMain Ag*.db lives in the same directory and survives a Prefetch wipe; it is
        # collected last so the shared MAM decode budget goes to the ``.pf`` files first.
        for volume in readable:
            yield from collect_superfetch_databases(volume)

    def _file_records(self, path: Path) -> Iterable[ArtifactRecord]:
        if not path.is_file():
            return
        stat_result = path.stat()
        if stat_result.st_size > MAX_PREFETCH_FILE_BYTES:
            # Real Prefetch files are a few hundred KiB: never load a huge ``.pf`` whole.
            yield build_prefetch_invalid_content_record(path, {"prefetch_size_exceeded": True}, stat_result)
            return
        source = hashed_source_or_refusal(self.name, path, algorithms=("sha256",), retain=MAX_PREFETCH_FILE_BYTES + 1)
        if isinstance(source, ArtifactRecord):
            yield source
            return
        blob, source_hashes = source.read(), source.hashes
        if len(blob) > MAX_PREFETCH_FILE_BYTES:
            header: dict[str, object] = {"binary_format_detected": False, "prefetch_size_exceeded": True}
        else:
            header = prefetch_blob_hints(blob)
        if not header.get("binary_format_detected"):
            record = build_prefetch_invalid_content_record(
                path, header, stat_result, prefix=blob[:4096], source_hashes=source_hashes
            )
            yield record
            if record.details["detected_content_kind"] == "mam-decompression-failed":
                yield from cut_source_rows(
                    self.name,
                    path,
                    f"{path.name} 프리패치 파일의 압축을 풀지 못했습니다. 파일이 잘렸거나 손상된 것으로 보이며, 실행 횟수와 실행 시각은 결과에 없습니다.",
                )
            elif record.details["prefetch_parse_status"] == "invalid-content":
                note_damaged_start(path)
            return
        all_referenced_paths = list(header.pop("referenced_paths_all", None) or header.get("referenced_paths") or [])
        reference_offsets = list(header.pop("referenced_source_offsets_all", None) or [])
        metric_indexes = list(header.pop("referenced_metric_indexes_all", None) or [])
        emitted_paths = all_referenced_paths[:MAX_PREFETCH_REFERENCE_ROWS]
        yield build_prefetch_file_record(
            path,
            header,
            stat_result,
            source_hashes,
            total_reference_count=len(all_referenced_paths),
            emitted_reference_count=len(emitted_paths),
        )
        if header.get("prefetch_incomplete"):
            yield from cut_source_rows(
                self.name,
                path,
                f"{path.name} 프리패치 파일이 잘려 있습니다. 파일에 적힌 크기 {header['declared_file_size']:,}바이트 가운데 {header['available_bytes']:,}바이트만 있어 "
                "참조한 파일과 볼륨의 목록이 일부만 있거나 없습니다.",
            )
        for index, referenced_path in enumerate(emitted_paths):
            yield build_prefetch_reference_record(
                path,
                str(referenced_path),
                index,
                header,
                source_hashes,
                source_offset=reference_offsets[index] if index < len(reference_offsets) else None,
                load_order_index=metric_indexes[index] if index < len(metric_indexes) else None,
            )
