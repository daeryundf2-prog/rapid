"""Rows for what a collector could not read, or stopped reading at a limit.

Both kinds use the ``collection-error`` type the shared refusal rows already use. An
unreadable path or undecodable file carries ``parser_error`` (the run summary counts it with
its reason); a reached limit carries ``truncated`` with the read and total row counts (the run
summary turns it into a step warning). ``reason_ko`` says why and what to do next.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path

from ..core.collection_index import ChangedDuringCollectionError
from ..core.collector_errors import (
    REASON_CORRUPT,
    REASON_CUT,
    REASON_LABELS_KO,
    REASON_LOCKED,
    REASON_PERMISSION,
    REASON_UNSUPPORTED,
    UNREAD_REASONS,
    classify_row_parser_error,
    has_only_a_log,
)
from ..core.deleted_storage import deleted_record_of
from ..core.extraction_failures.stage_files import DELETED_SWEEP_DIR
from ..core.link_safe_walk import info_is_link
from ..core.models import ArtifactRecord
from ..core.no_content import (
    EMPTY_FILE_STATUS,
    is_companion_file,
    is_companion_name,
    is_empty_file,
)
from ..core.provider_progress import StageCancelled
from ._shared import (
    SnapshotScratchError,
    changed_source_record,
    unreadable_source_record,
)

COLLECTION_ERROR_TYPE = "collection-error"
_NEXT_STEP_KO = {
    REASON_PERMISSION: "관리자 권한으로 다시 수집하거나 디스크 이미지로 분석하세요.",
}
_NO_SCRATCH_NEXT_STEP_KO = "임시 폴더의 여유 공간을 확보한 뒤 다시 분석하세요."
_DEFAULT_NEXT_STEP_KO = "원본 매체와 파일 상태를 확인한 뒤 다시 수집하세요."


def unreadable_path_record(
    provider: str, path: Path, exc: OSError, *, subject_ko: str = "이 경로를"
) -> ArtifactRecord:
    """The refusal row of ``path`` (or of the path below it that ``exc`` names), with the Korean reason.

    ``subject_ko`` names what was given up, with its object particle. An access denial is reported at the
    topmost folder that refuses to be listed, so one denied profile is one row however many stores it holds.
    """
    failed = Path(exc.filename) if isinstance(exc.filename, str) and exc.filename else path
    if isinstance(exc, PermissionError):
        failed = _topmost_denied_folder(failed)
    if isinstance(exc, ChangedDuringCollectionError):
        record = changed_source_record(provider, failed)
    else:
        record = unreadable_source_record(provider, failed, exc)
    reason = classify_row_parser_error(record.details)
    next_step = (
        _NO_SCRATCH_NEXT_STEP_KO
        if isinstance(exc, SnapshotScratchError)
        else _NEXT_STEP_KO.get(reason, _DEFAULT_NEXT_STEP_KO)
    )
    record.details.update(
        {
            "error_type": type(exc).__name__,
            "scope_path": str(path.absolute()),
            "os_error": exc.strerror or str(exc),
            "reason_ko": f"{subject_ko} 끝까지 읽지 못해 남은 항목을 건너뛰고 다음 항목부터 계속 수집했습니다: "
            f"{REASON_LABELS_KO[reason]}. {next_step}",
        }
    )
    if reason == REASON_LOCKED:
        record.details["reason_ko"] = f"다른 프로그램이나 Windows가 {record.path.rpartition(os.sep)[2]} 파일을 쓰고 있어 읽지 못했습니다."
    record.details["error"] = record.details["reason_ko"]
    return record


def _topmost_denied_folder(path: Path) -> Path:
    denied = path
    for parent in path.parents:
        try:
            with os.scandir(parent):
                break
        except PermissionError:
            denied = parent
        except OSError:
            break
    return denied


# WHY: a source with damaged bytes was read as far as it can be, and reading it again gives the same.
DAMAGED = "damaged"
UNSUPPORTED_COMPRESSION = "compressed-unsupported"
def says_error(row: object) -> bool:
    details = getattr(row, "details", None)
    return isinstance(details, Mapping) and details.get("parser_error") is True


def says_unread(row: ArtifactRecord) -> bool:
    """Whether an error row reports that the system refused its source."""
    return row_reason(row) in UNREAD_REASONS


def row_reason(row: ArtifactRecord) -> str:
    return classify_row_parser_error(row.details)


def says_incomplete(row: ArtifactRecord) -> bool:
    """Whether an error row reports that its source could not be read, or not in full."""
    return row.details.get("collection_status") == "unreadable-partial" or classify_row_parser_error(row.details) in UNREAD_REASONS


def named_in_passing(row: ArtifactRecord) -> dict[str, str]:
    """The file of an error row that this collector does not need, for the summary; the collector counts no error."""
    return {"path": row.path, "reason": REASON_LABELS_KO[classify_row_parser_error(row.details)]}


def failed_source_record(provider: str, path: Path, reason_ko: str, **details: object) -> ArtifactRecord:
    """A source (or archive member) that was reached but could not be read as its format."""
    return _coverage_record(
        provider, path, reason_ko, {"parser_error": True, "collection_status": "unreadable-partial", **details}
    )


def absent_source_record(provider: str, path: Path, reason_ko: str, **details: object) -> ArtifactRecord:
    """A file that the evidence names but does not hold; nothing was refused or damaged."""
    return _coverage_record(provider, path, reason_ko, details)


def is_deleted_copy(path: Path) -> bool:
    """Whether ``path`` holds what was recovered of a deleted file."""
    return DELETED_SWEEP_DIR in path.parts or deleted_record_of(path) is not None


_COMPONENT_STORE = "winsxs"
_BLANK_LOGS = re.compile(r"edbtmp\.log|edbres.*\.(?:log|jrs)|etwrt.*\.etl", re.IGNORECASE)


def is_filler(path: Path) -> bool:
    """WHY: format: files of a sound PC that are not of the format their name says and hold no record: the component store keeps
    the files of updates compressed (``DCS``, ``DCD``, ``DCH``, ``DCM`` and the byte 1), log files made ahead of their use hold
    zeros only, and Dropbox keeps a token in ``unlink.db``. Calling them damaged would leave the result of each PC incomplete."""
    try:
        if path.name.lower() == "unlink.db" and any(part.lower() == "dropbox" for part in path.parts):
            return True
        if any(part.lower() == _COMPONENT_STORE for part in path.parts):
            with path.open("rb") as handle:
                head = handle.read(4)
            return head[:2] == b"DC" and head[2:3] in (b"S", b"D", b"H", b"M") and head[3:] == b"\x01"
        if _BLANK_LOGS.fullmatch(path.name) is None:
            return False
        with path.open("rb") as handle:
            return not any(any(block) for block in iter(lambda: handle.read(1 << 20), b""))
    except OSError:
        return False


def cut_source_rows(provider: str, path: Path, reason_ko: str, **details: object) -> Iterator[ArtifactRecord]:
    """The row that names a file which ends early or is damaged in part, so that the step does not count as complete.

    WHY: provenance: the copy of a deleted file can end early because other files use its place by now. That is no damage of
    the evidence; its own rows say what it lacks."""
    if not is_deleted_copy(path):
        yield failed_source_record(provider, path, reason_ko, reason=REASON_CUT, error_type=REASON_CUT, **details)


def damaged_start_text(path: Path) -> str:
    return (
        f"{path.name} 파일의 앞부분이 손상되었거나 다른 내용으로 바뀌어 이 파일의 기록을 읽지 못했거나 일부만 읽었습니다. "
        "이 파일에 기록이 없다고 판단하지 마세요."
    )


def damaged_start_rows(provider: str, path: Path, *, damaged: bool = True) -> Iterator[ArtifactRecord]:
    """The row of a file that does not begin as its format does; none for an empty file, which holds nothing.

    Without ``damaged`` the file can also be an encrypted one."""
    if has_only_a_log(path):
        yield from cut_source_rows(
            provider, path, f"{path.name}은(는) 빈 파일이고 기록은 옆의 {path.name}-wal 파일에만 있어 읽지 못했습니다. 이 파일에 기록이 없다고 판단하지 마세요."
        )
    elif path.stat().st_size:
        unknown = f"{path.name} 파일의 형식을 알아볼 수 없어 기록을 읽지 못했습니다. 암호화되었거나 앞부분이 손상되었을 수 있습니다."
        yield from cut_source_rows(provider, path, damaged_start_text(path) if damaged else unknown)


def incomplete_mail_note(path: Path, count: int) -> str:
    """Names a mailbox that holds messages without an end before its last one."""
    return f"{path} — 이 메일함의 메일 {count:,}통은 중간에서 끝나 뒷부분의 본문과 첨부가 없을 수 있습니다. 잘린 첨부의 크기와 해시는 남아 있는 부분의 값입니다."


def unread_page_rows(
    provider: str, path: Path, pages: int, *, cut_pages: int = 0, damaged_pages: int = 0
) -> Iterator[ArtifactRecord]:
    """The row of a database that was not read whole; none for a sound one.

    ``pages``: pages that the reader met and could not read; ``cut_pages``: at least so many are past the end of the file;
    ``damaged_pages``: pages that were read although their checksum does not hold."""
    said = []
    if pages or cut_pages:
        count = f"적어도 {max(pages, cut_pages):,}개" if cut_pages else f"{pages:,}개"
        said.append(f"페이지 {count}를 읽지 못했습니다. 그 페이지의 기록은 결과에 없습니다.")
    if damaged_pages:
        said.append(f"페이지 {damaged_pages:,}개는 검사값이 맞지 않아 그 페이지의 기록이 빠졌거나 값이 틀릴 수 있습니다.")
    if said:
        yield from cut_source_rows(
            provider,
            path,
            f"{path.name} 데이터베이스가 잘렸거나 손상되었습니다. {' '.join(said)}",
            unread_page_count=max(pages, cut_pages),
            damaged_page_count=damaged_pages,
        )

def truncated_source_record(
    provider: str, path: Path, reason_ko: str, *, rows_read: int, rows_total: int | None = None, **details: object
) -> ArtifactRecord:
    """A source of which only the first ``rows_read`` rows were kept (``rows_total`` when it is known)."""
    counts: dict[str, object] = {"truncated": True, "rows_read": rows_read}
    if rows_total is not None:
        counts.update({"rows_total": rows_total, "truncated_rows": rows_total - rows_read})
    return _coverage_record(provider, path, reason_ko, {**counts, **details})


def _coverage_record(provider: str, path: Path, reason_ko: str, details: dict[str, object]) -> ArtifactRecord:
    source_path = str(path.absolute())
    return ArtifactRecord(
        provider=provider,
        artifact_type=COLLECTION_ERROR_TYPE,
        path=source_path,
        supported=True,
        details={"source_path": source_path, "reason_ko": reason_ko, "error": reason_ko, **details},
    )


def empty_source_record(provider: str, path: Path) -> ArtifactRecord:
    """A file of 0 bytes: it is listed as empty, and nothing of it was left unread."""
    return _coverage_record(provider, path, _empty_file_text(path), {"coverage_status": EMPTY_FILE_STATUS})


def _empty_file_text(path: Path) -> str:
    return f"{path.name}: 빈 파일(0바이트)이라 읽을 내용이 없습니다. 손상으로 세지 않았습니다."


def without_empty_sources(records: Iterable[ArtifactRecord]) -> Iterator[ArtifactRecord]:
    """``records`` without those of macOS companion files; an error row of a 0-byte file says that the file is empty."""
    companions: dict[str, bool] = {}
    for record in records:
        path = str(getattr(record, "path", ""))
        if is_companion_name(path):
            if path not in companions:
                companions[path] = is_companion_file(Path(path))
            if companions[path]:
                continue
        details = getattr(record, "details", None)
        # WHY: evidence that was refused, or cut while it was read, had content; only bytes that did not parse can be missing ones.
        if (
            isinstance(details, dict)
            and details.get("parser_error") is True
            and classify_row_parser_error(details) == REASON_CORRUPT
            and is_empty_file(Path(path))
        ):
            for key in ("parser_error", "error_type", "collection_status", "reason"):
                details.pop(key, None)
            text = _empty_file_text(Path(path))
            details.update(error=text, reason_ko=text, coverage_status=EMPTY_FILE_STATUS)
        yield record


def with_unread_files(
    provider: str,
    records: Iterable[ArtifactRecord],
    *,
    subject_ko: str,
    is_loss: Callable[[ArtifactRecord], bool],
    lost_values: Callable[[ArtifactRecord], Iterable[Mapping[str, object]]] = lambda _record: (),
) -> Iterator[ArtifactRecord]:
    """``records``, then one row per file that their diagnostic rows (``supported`` false) say was not read to its end.

    A diagnostic names one place of a file by its ``reason``; the run counts files. ``is_loss`` leaves out diagnostics that
    cost no record. One with an ``errno`` is a refused read, a reason ending in ``-limit`` a limit of this program,
    ``compressed-unsupported`` a compression this program cannot unpack here, any other damage. ``lost_values`` gives the
    same kind of notes for the values that are missing from a record that was read."""
    refused: dict[str, OSError] = {}
    damaged: dict[str, Counter[str]] = {}
    limited: dict[str, Counter[str]] = {}
    packed: dict[str, Counter[str]] = {}
    read: Counter[str] = Counter()
    noted: set[tuple[str, object]] = set()
    named: set[str] = set()
    for record in records:
        if says_error(record) and says_incomplete(record):
            named.add(record.path)
        yield record
        reason = str(record.details.get("reason") or "")
        if record.supported:
            read[record.path] += 1
            for note in lost_values(record):
                # WHY: the entries of a journal artifact share one stored value, which is one place of the file.
                place = (record.path, note.get("source_offset"))
                if place in noted:
                    continue
                noted.add(place)
                missing = str(note.get("reason") or "")
                if missing == UNSUPPORTED_COMPRESSION:
                    packed.setdefault(record.path, Counter())[str(note.get("codec") or "")] += 1
                else:
                    (limited if missing.endswith("-limit") else damaged).setdefault(record.path, Counter())[missing] += 1
        elif not is_loss(record):
            continue
        elif isinstance(number := record.details.get("errno"), int):
            refused.setdefault(record.path, OSError(number, os.strerror(number), record.path))
        else:
            (limited if reason.endswith("-limit") else damaged).setdefault(record.path, Counter())[reason] += 1
    for path, exc in refused.items():
        yield unreadable_path_record(provider, Path(path), exc, subject_ko=subject_ko)
    for path, codecs in packed.items():
        if path in refused:
            continue
        name = " · ".join(sorted(codecs))
        yield failed_source_record(
            provider,
            Path(path),
            f"{Path(path).name}: {subject_ko} 읽었지만 값 {codecs.total():,}개는 {name}로 압축돼 있고 이 컴퓨터의 Rapid에 {name} 지원이 없어 "
            "풀지 못했습니다. 파일이 손상된 것은 아닙니다. 해당 항목에는 메시지 같은 내용이 빠져 있으니 journalctl --file로 원본에서 확인하세요.",
            collection_status=UNSUPPORTED_COMPRESSION,
            reason=REASON_UNSUPPORTED,
            unread_reasons={f"{UNSUPPORTED_COMPRESSION}:{codec}": count for codec, count in codecs.items()},
            rows_read=read[path],
        )
    for path, reasons in damaged.items():
        if path in refused or path in named:
            continue
        name = Path(path).name
        yield failed_source_record(
            provider,
            Path(path),
            f"{name}: {subject_ko} 끝까지 읽지 못했습니다. 잘렸거나 손상된 곳이 {reasons.total():,}군데 있고 기록 {read[path]:,}건을 "
            "읽었습니다. 빠진 기록이 있을 수 있으니 원본에서 확인하세요.",
            collection_status=DAMAGED,
            unread_reasons=dict(reasons),
            rows_read=read[path],
        )
    for path, reasons in limited.items():
        if path in refused or path in damaged or path in packed:
            continue
        yield truncated_source_record(
            provider,
            Path(path),
            f"{Path(path).name}: {subject_ko} 읽기 상한까지만 읽었습니다(기록 {read[path]:,}건). 나머지는 원본에서 직접 확인하세요.",
            rows_read=read[path],
            unread_reasons=dict(reasons),
        )


def isolated_rows(
    provider: str,
    path: Path,
    collect: Callable[[], Iterable[ArtifactRecord]],
    *,
    subject_ko: str = "이 경로를",
    **details: object,
) -> Iterator[ArtifactRecord]:
    """Rows of ``collect()``; a failure ends them with one row that says so, and the caller goes on with the next source."""
    try:
        yield from collect()
    except StageCancelled:
        raise
    except OSError as exc:
        record = unreadable_path_record(provider, path, exc, subject_ko=subject_ko)
        record.details.update(details)
        yield record
    except Exception as exc:
        # WHY: evidence completeness: one damaged source is reported and the others are still read.
        yield failed_source_record(
            provider,
            path,
            f"{subject_ko} 읽는 중 오류가 나 남은 항목이 빠졌습니다({type(exc).__name__}: {str(exc)[:200]}). "
            "이 오류를 개발사에 알리고 해당 항목은 원본에서 직접 확인하세요.",
            reason="collector-stopped",
            error_type=type(exc).__name__,
            **details,
        )


def collect_homes(
    provider: str,
    parent: Path,
    list_homes: Callable[[], Iterable[Path]],
    collect_home: Callable[[Path], Iterable[ArtifactRecord]],
) -> Iterator[ArtifactRecord]:
    """``collect_home`` for every user folder, so one denied profile never hides the other users.

    ``list_homes`` gives the entries of ``parent`` unchecked; entries that are not folders are skipped.
    A home whose listing is denied still has its known paths tried: on Windows they can stay reachable.
    """
    try:
        homes = list(list_homes())
    except OSError as exc:
        yield unreadable_path_record(provider, parent, exc, subject_ko="사용자 폴더 목록을")
        return
    for home in homes:
        yield from without_repeated_refusals(_home_rows(provider, home, collect_home))


def _home_rows(
    provider: str, home: Path, collect_home: Callable[[Path], Iterable[ArtifactRecord]]
) -> Iterator[ArtifactRecord]:
    subject_ko = "사용자 폴더를"
    try:
        if not home.is_dir():
            return
        # WHY: Windows keeps "Default User"/"All Users" as junctions that refuse listing to everyone;
        # their target folder is collected under its own name, so that refusal hides no evidence.
        if not info_is_link(os.lstat(home)):
            with os.scandir(home):
                pass
    except OSError as exc:
        yield unreadable_path_record(provider, home, exc, subject_ko=subject_ko)
    yield from isolated_rows(provider, home, lambda: collect_home(home), subject_ko=subject_ko)


def without_repeated_refusals(records: Iterable[ArtifactRecord]) -> Iterator[ArtifactRecord]:
    """Keep one refusal row per path and cause, for a provider that walks the same folder more than once."""
    refused: set[tuple[str, object]] = set()
    for record in records:
        if record.artifact_type == COLLECTION_ERROR_TYPE:
            key = (record.path, record.details.get("errno") or record.details.get("reason_ko"))
            if key in refused:
                continue
            refused.add(key)
        yield record
