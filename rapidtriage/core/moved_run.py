"""Evidence files a finished run extracted into its own folder, when that folder is at another place now.

Output rows, bookmarks and the run summary keep the paths the run recorded. A path below the recorded
run folder is read at the same place below the folder the run was opened from; every other path stays
as it is. The result is only ever inside that folder, and callers still check it against the run's roots.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from functools import lru_cache
from pathlib import Path

from .extraction_failures.stage_files import (
    E01_STAGE_STATUS_NAME,
    RAW_IMAGE_STAGE_STATUS_NAME,
)
from .local_paths import names_remote_or_device
from .run_summary_file import (
    NOT_INCLUDED_NAME,
    RECEIVED_KEY,
    confined_place,
    recorded_path_here,
)
from .source_paths import recorded_path


def _source(summary: Mapping[str, object]) -> Mapping[str, object]:
    source = summary.get("source")
    return source if isinstance(source, Mapping) else {}


@lru_cache(maxsize=64)
def _extracted_into(checkpoint: str, _mtime_ns: int, _size: int) -> str:
    """The folder the extraction of this stage recorded that it wrote to; empty when it recorded none."""
    try:
        payload = json.loads(Path(checkpoint).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(payload, Mapping):
        return ""
    manifest = payload.get("recovered_root_manifest")
    root = manifest.get("root") if isinstance(manifest, Mapping) else None
    return str(root or payload.get("extract_dir") or "")


def _same_text(left: str, right: str) -> bool:
    return left.replace("\\", "/").rstrip("/").casefold() == right.replace("\\", "/").rstrip("/").casefold()


def foreign_extraction(summary: Mapping[str, object]) -> str:
    """Why the extracted files in the moved folder are not this run's, or an empty string.

    Like the verdicts of a moved run (``case_db.run_case``), the files are this run's unless what the
    extraction itself recorded names another place than the run summary does."""
    recorded = str(_source(summary).get("analysis_root") or "")
    here = recorded_path_here(summary, recorded)
    if not recorded or here == recorded:
        return ""
    for name in (E01_STAGE_STATUS_NAME, RAW_IMAGE_STAGE_STATUS_NAME):
        checkpoint = Path(here).parent / name
        try:
            status = checkpoint.stat()
        except OSError:
            continue
        extracted = _extracted_into(str(checkpoint), status.st_mtime_ns, status.st_size)
        if extracted and not _same_text(extracted, recorded):
            return (
                "이 폴더에 있는 추출 파일은 이 처리 작업이 만든 것이 아닙니다"
                f"(추출 기록: {extracted}, 처리 작업 기록: {recorded}). 처리 작업 폴더를 통째로 옮겼는지 확인하십시오."
            )
    return ""


def evidence_locator(summary: Mapping[str, object]) -> Callable[[str], str]:
    """Where a path the run recorded is now. Extracted files of another run are left at the recorded path."""
    stage = str(_source(summary).get("stage_dir") or "")
    # WHY: evidence: a case file from another PC must not name a folder of this one, so its paths are only ever looked for below the run.
    foreign = bool(foreign_extraction(summary)) and not summary.get(RECEIVED_KEY)

    def locate(recorded: str) -> str:
        here = recorded_path_here(summary, recorded)
        if foreign and here != recorded and here.startswith(recorded_path_here(summary, stage)):
            return recorded
        return here

    return locate


def output_locator(summary: Mapping[str, object]) -> Callable[[str], str]:
    """Where an output file of the run that a saved decision names is now."""
    if not summary.get(RECEIVED_KEY):
        return evidence_locator(summary)
    outputs = summary.get("outputs")
    own = {Path(str(path)).name: str(path) for path in outputs.values() if path} if isinstance(outputs, Mapping) else {}
    nowhere = Path(str(summary.get("output_dir") or "")) / NOT_INCLUDED_NAME

    def locate(recorded: str) -> str:
        # WHY: evidence: the decision was written on another PC and can name any file of this one, or one on a server.
        name = recorded_path(recorded).name
        # WHY: evidence: on Windows such a name leads to another drive or to a hidden stream of a file, not to one in this folder.
        return own.get(name) or str(nowhere if ":" in name else nowhere / name)

    return locate


def opened_place(summary: Mapping[str, object], recorded: str) -> Path:
    """The file or folder that a reader opens for ``recorded``, resolved; see :func:`confined_place` for a run from another PC."""
    place = recorded_path_here(summary, recorded) if summary.get(RECEIVED_KEY) else recorded
    return confined_place(summary, Path(place).expanduser().resolve())


def received_filter(summary: Mapping[str, object]) -> Callable[[str], bool] | None:
    """Whether a path that the rows of a run from another PC name may be read; ``None`` for every other run."""
    if not summary.get(RECEIVED_KEY):
        return None
    locate = evidence_locator(summary)

    def allowed(raw: str) -> bool:
        try:
            place = Path(locate(raw))
            return not names_remote_or_device(str(place)) and confined_place(summary, place.resolve()) == place.resolve()
        except (OSError, RuntimeError, ValueError):
            return False

    return allowed


def moved_folder_note(summary: Mapping[str, object], recorded: str) -> str:
    """What to tell an analyst whose file is not in the moved run folder; empty for any other path."""
    here = recorded_path_here(summary, recorded)
    if here == recorded:
        return ""
    return foreign_extraction(summary) or (
        f"처리 작업 폴더가 {summary.get('recorded_output_dir')}에서 {summary.get('output_dir')}(으)로 옮겨졌고, "
        f"옮긴 폴더에 이 파일의 추출 사본이 없습니다: {here}. 추출 파일까지 폴더를 통째로 옮겼는지 확인하십시오."
    )
