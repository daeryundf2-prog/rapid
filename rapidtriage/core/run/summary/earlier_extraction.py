"""What is known to be wrong in the extraction of a run that an earlier version made."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ...e01_native import FAT_READER_TOOL
from ...extraction_failures.fat_listing import FAT_ENTRY_LOG_NAME, SYSTEM_DIR_NAME

COMPRESSED_TAIL_NOTICE = (
    "이전 버전으로 추출한 결과입니다. NTFS로 압축된 파일은 마지막 부분이 덜 풀린 채 추출됐을 수 있고, 그러면 그 파일의 내용과 "
    "해시가 원본과 다릅니다(크기는 같음). 압축된 파일의 내용이나 해시를 근거로 쓰려면 이미지를 --resume 없이 다시 처리하십시오."
)
_SLEUTH_KIT_TOOLS = {"mmls", "tsk_recover"}


def _mapping(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def _read_without_sleuth_kit(source: Mapping[str, object]) -> bool:
    """Whether the built-in readers took a raw image or virtual disk: they do when Sleuth Kit is missing."""
    workflow = _mapping(source.get("raw_split_workflow_manifest") or source.get("virtual_disk_workflow_manifest"))
    stages = workflow.get("stages")
    for stage in stages if isinstance(stages, list) else ():
        missing = _mapping(_mapping(stage).get("evidence")).get("missing_tools")
        if isinstance(missing, list) and _SLEUTH_KIT_TOOLS.intersection(map(str, missing)):
            return True
    return False


def _took_fat_partition(source: Mapping[str, object]) -> bool:
    """Whether the files of a raw image or virtual disk came from a FAT or exFAT partition: earlier summaries do not
    name the reader, but it left its entry log next to the extracted tree, and most of its notes name that log."""
    notes = source.get("extraction_notes")
    if isinstance(notes, list) and any(FAT_ENTRY_LOG_NAME in str(note) for note in notes):
        return True
    root = source.get("analysis_root")
    return isinstance(root, str) and bool(root) and (Path(root).parent / SYSTEM_DIR_NAME / FAT_ENTRY_LOG_NAME).is_file()


def earlier_extraction_warnings(summary: Mapping[str, object]) -> list[dict[str, object]]:
    """Warnings for a stored run summary, in the form of its own ``warnings`` rows."""
    source = _mapping(summary.get("source"))
    if source.get("type") == "e01":
        manifest = _mapping(source.get("recovered_root_manifest"))
        stats = manifest.get("native_extraction_stats")
        built_in = isinstance(stats, Mapping) and not str(manifest.get("engine") or "").endswith(FAT_READER_TOOL)
    else:
        stats = source.get("native_extraction_stats")
        built_in = (
            source.get("type") in {"raw-image", "virtual-disk"}
            and _read_without_sleuth_kit(source)
            and not _took_fat_partition(source)
        )
    # WHY: this counter came with the corrected reader, so a summary without it holds evidence copies of the old one.
    if not built_in or "undecoded_compressed_files" in _mapping(stats):
        return []
    return [{"step": "", "level": "warning", "message": COMPRESSED_TAIL_NOTICE}]
