"""NTFS volume information from $Boot and $MFT record 3."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.files import RUN_OUTPUT_DIR_PREFIX, is_active_run_output_dir
from ....core.models import ArtifactRecord
from ....core.ntfs_volume import read_volume_information
from ..._walk import iter_evidence_paths
from .values import base_details, make_record, sha256_of

# ---------------------------------------------------------------------------
# NTFS volume information ($Boot VBR + $MFT record 3 = $Volume)
# ---------------------------------------------------------------------------


# Run output folders whose ``ntfs-meta`` analyses extracted ``$Boot`` / ``$MFT`` (R6 S2):
# ``<root>/rapidtriage-run*/analyses/<id>/ntfs/`` (a folder run; the evidence walk itself prunes
# run outputs) and ``<run output>/analyses/<id>/ntfs/`` when ``root`` lies inside a run output
# folder (an E01 run's extraction root, e.g. ``<output>/<stage>/fs``). R6 S2 review: only the
# output folder of a run active in this process counts (``core.files.register_run_output_dir``);
# a ``rapidtriage-run*`` folder planted in the evidence is never read as the tool's own output.
ANALYSIS_NTFS_GLOB = ("analyses", "*", "ntfs")
ANALYSIS_BOOT_NAMES = ("$Boot", "Boot.bin", "$Boot.bin")
ANALYSIS_MFT_NAMES = ("MFT.bin", "$MFT")
MAX_ANALYSIS_NTFS_FOLDERS = 64
RUN_OUTPUT_MARKERS = ("rapidtriage-run-summary.json", "rapidtriage-run-plan.json")
RUN_OUTPUT_ANCESTOR_LEVELS = 3


def _run_output_folders(root: Path) -> list[Path]:
    runs: list[Path] = []
    try:
        runs.extend(
            sorted(
                (item for item in root.iterdir() if item.name.startswith(RUN_OUTPUT_DIR_PREFIX) and item.is_dir() and not item.is_symlink()),
                key=lambda item: item.name.lower(),
            )
        )
    except OSError:
        pass
    for ancestor in [root, *list(root.parents)[:RUN_OUTPUT_ANCESTOR_LEVELS]]:
        if ancestor not in runs and any((ancestor / marker).is_file() for marker in RUN_OUTPUT_MARKERS):
            runs.append(ancestor)
    return [run for run in runs if is_active_run_output_dir(run)]


def analysis_ntfs_folders(root: Path) -> list[tuple[Path, dict[str, Path]]]:
    """``ntfs-meta`` extraction folders of the run output folders inside or above ``root``."""
    found: list[tuple[Path, dict[str, Path]]] = []
    for run in _run_output_folders(root):
        for folder in sorted(run.glob("/".join(ANALYSIS_NTFS_GLOB)), key=lambda item: str(item).lower()):
            if len(found) >= MAX_ANALYSIS_NTFS_FOLDERS:
                return found
            if not folder.is_dir() or folder.is_symlink():
                continue
            members: dict[str, Path] = {}
            for key, names in (("$boot", ANALYSIS_BOOT_NAMES), ("$mft", ANALYSIS_MFT_NAMES)):
                match = next((folder / name for name in names if (folder / name).is_file()), None)
                if match is not None:
                    members[key] = match
            if members:
                found.append((folder, members))
    return found


def collect_ntfs_volume_information(root: Path, provider: str) -> Iterable[ArtifactRecord]:
    """One row per folder holding ``$Boot`` and/or ``$MFT`` (record 3 = ``$Volume``).

    Also reads the ``ntfs/`` folders of ``ntfs-meta`` analyses in this root's run output
    folders (``$Boot`` extracted from an image, R6 S2), so the volume serial of an E01 meets the
    LNK volume serials in 통합 보기 from the next run on; one row per distinct volume serial."""
    folders: dict[Path, dict[str, Path]] = {}
    for path in iter_evidence_paths(root, "*"):
        name = path.name.lower()
        if name in {"$boot", "$mft"} and path.is_file():
            folders.setdefault(path.parent, {})[name] = path
    analysis_folders = dict(analysis_ntfs_folders(root)) if root.is_dir() else {}
    seen_serials: set[str] = set()
    for folder in [
        *sorted(folders, key=lambda item: str(item).lower()),
        *(folder for folder in analysis_folders if folder not in folders),
    ]:
        from_analysis = folder in analysis_folders and folder not in folders
        members = analysis_folders[folder] if from_analysis else folders[folder]
        boot_path = members.get("$boot")
        mft_path = members.get("$mft")
        fields = read_volume_information(boot_path, mft_path)
        if fields.get("vbr_parse_status") not in (None, "parsed") and fields.get("volume_record_status") != "parsed":
            continue  # neither part decoded: not an NTFS metadata folder
        serial = str(fields.get("volume_serial_number_64") or "")
        if from_analysis and (not serial or serial in seen_serials):
            continue  # an analysis folder adds a volume serial the evidence tree has not shown
        if serial:
            seen_serials.add(serial)
        primary = boot_path or mft_path
        if primary is None:
            continue
        details = base_details(primary, source_format="ntfs-metadata", hashes=False)
        details.update(
            {
                "source_hashes": sha256_of(boot_path) if boot_path is not None else {},
                "boot_source_path": str(boot_path.resolve()) if boot_path is not None else "",
                "mft_source_path": str(mft_path.resolve()) if mft_path is not None else "",
                "volume_record_number": 3 if mft_path is not None else None,
                **fields,
                **({"volume_source": "ntfs-meta-analysis", "analysis_id": folder.parent.name} if from_analysis else {}),
                "source_offset": 0,
                "label": "NTFS 볼륨 정보",
                "evidence_note": "볼륨 일련번호(VSN)는 LNK·Prefetch·이벤트 1006의 볼륨 시리얼과 같은 값(하위 4바이트)입니다. 8바이트 전체는 volume_serial_number_64.",
                "raw_preview": f"{fields.get('volume_label') or '-'} VSN {fields.get('volume_serial_display') or '-'} NTFS {fields.get('ntfs_version') or '-'}",
            }
        )
        if fields.get("volume_dirty"):
            details["risk_flags"] = ["ntfs-volume-dirty"]
        yield make_record(provider, "ntfs-volume-information", primary, details)
