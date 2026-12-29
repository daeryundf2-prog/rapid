from __future__ import annotations

import datetime as dt
import json
import os
import stat
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path

from .artifact_profiles import iter_payload_records, resolve_records_path
from .collector_errors import (
    REASON_LOCKED,
    REASON_PERMISSION,
    classify_collector_error,
)
from .filetime import unix_ns_to_iso
from .hash_cache import compute_hashes_cached, hash_stream
from .local_paths import lexically_within, names_remote_or_device
from .zip_members import ARCHIVED_SOURCE_SEPARATOR

HASH_ALGORITHMS = ("md5", "sha1", "sha256")
# WHY: one cap on report items per export (case report, reviewer bundle, submission manifest and its file download) so a downloaded evidence manifest never skips items the generating request carried.
REPORT_MAX_ITEMS = 5000


def bookmark_in_report(bookmark: Mapping[str, object]) -> bool:
    """A case bookmark is a report candidate only by its persisted review state."""
    review = bookmark.get("review")
    return isinstance(review, Mapping) and bool(review.get("include_in_report"))


def bookmarks_here(case_payload: Mapping[str, object], locate: Callable[[str], str]) -> Mapping[str, object]:
    """``case_payload`` with the evidence and output files of its bookmarks where ``locate`` says they are now.

    A bookmark whose evidence moved keeps the path its output row names as ``reference.recorded_path``."""
    bookmarks = case_payload.get("bookmarks")
    if not isinstance(bookmarks, list):
        return case_payload

    def moved(bookmark: object) -> object:
        if not isinstance(bookmark, Mapping):
            return bookmark
        snapshot, reference = bookmark.get("snapshot"), bookmark.get("reference")
        snapshot = dict(snapshot) if isinstance(snapshot, Mapping) else {}
        reference = dict(reference) if isinstance(reference, Mapping) else {}
        path, file = str(snapshot.get("path") or ""), str(reference.get("file") or "")
        if locate(path) == path and locate(file) == file:
            return bookmark
        if locate(path) != path:
            reference["recorded_path"] = path
            snapshot["path"] = locate(path)
        if file:
            reference["file"] = locate(file)
        return {**bookmark, "snapshot": snapshot, "reference": reference}

    return {**case_payload, "bookmarks": [moved(bookmark) for bookmark in bookmarks]}


def _source_mode(path: Path) -> int:
    # WHY: Access errors cannot establish that an evidence path names an embedded member.
    try:
        return path.stat().st_mode
    except (FileNotFoundError, NotADirectoryError):
        return 0


def case_identity(details: Mapping[str, object] | None, evidence: Mapping[str, object] | None) -> dict[str, str]:
    """Which case and evidence a file that leaves the tool is about, as the examiner registered them."""
    details, evidence = details or {}, evidence or {}
    named = {
        "case_number": details.get("case_number"),
        "case_name": details.get("case_name"),
        "evidence_number": evidence.get("evidence_number"),
        "evidence_name": evidence.get("display_name"),
    }
    return {key: str(value) for key, value in named.items() if value}


def build_submission_manifest(
    case_payload: Mapping[str, object],
    *,
    allowed_roots: Sequence[Path],
    include_all: bool = False,
    max_items: int = REPORT_MAX_ITEMS,
    locate: Callable[[str], str] = str,
    case: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Fresh hashes of the file behind every report candidate.

    An item stored inside another file (a mail of a PST, a member of a ZIP, a named stream) is hashed as
    the file that holds it; ``evidence.item_path`` then names the item. ``locate`` says where a path the
    run recorded is now."""
    bookmarks = case_payload.get("bookmarks")
    rows = [item for item in bookmarks if isinstance(item, Mapping)] if isinstance(bookmarks, list) else []
    allowed = [root.expanduser().resolve() for root in allowed_roots]
    items: list[dict[str, object]] = []
    skipped: list[dict[str, object]] = []
    source_cache: dict[str, object] = {}

    for bookmark in rows:
        review = bookmark.get("review")
        review_payload = dict(review) if isinstance(review, Mapping) else {}
        if not include_all and not bookmark_in_report(bookmark):
            continue
        if max_items and len(items) >= max_items:
            skipped.append(build_skip(bookmark, reason="max-items"))
            continue

        reference = bookmark.get("reference")
        case_db = reference.get("case_db") if isinstance(reference, Mapping) else None
        if isinstance(case_db, Mapping) and case_db.get("unresolved_reason"):
            # A case-DB review mark whose output row cannot be cited (core/review_submission.py).
            skipped.append(build_skip(bookmark, reason=str(case_db["unresolved_reason"])))
            continue

        snapshot = bookmark.get("snapshot")
        snapshot_payload = snapshot if isinstance(snapshot, Mapping) else {}
        reference_payload = dict(reference) if isinstance(reference, Mapping) else {}
        withheld = verify_reference_row(reference_payload, source_cache)
        raw_path = snapshot_payload.get("path")
        holder_reference: Mapping[str, object] | None = None
        if reference_payload.get("command") == "indicators":
            raw_path, holder_reference = _indicator_file(reference_payload, raw_path, source_cache, locate)
        if not isinstance(raw_path, str) or not raw_path:
            skipped.append(build_skip(bookmark, reason=withheld or "no-source-path"))
            continue
        raw_path = locate(raw_path)

        if names_remote_or_device(raw_path) and not any(lexically_within(raw_path, str(root)) for root in allowed):
            skipped.append(build_skip(bookmark, path=Path(raw_path), reason="outside-allowed-roots"))
            continue
        try:
            source_path = Path(raw_path).expanduser().resolve()
            mode = _source_mode(source_path)
        except OSError:
            skipped.append(build_skip(bookmark, path=Path(raw_path), reason="source-unreadable"))
            continue
        item_path = ""
        if not withheld and any(source_path.is_relative_to(root) for root in allowed) and not mode:
            holder = holding_file(raw_path, holder_reference or reference_payload, source_cache, locate)
            if holder and not names_remote_or_device(holder):
                try:
                    source_path, item_path = Path(holder).expanduser().resolve(), raw_path
                    mode = _source_mode(source_path)
                except OSError:
                    skipped.append(build_skip(bookmark, path=Path(holder), reason="source-unreadable"))
                    continue
        if not any(source_path.is_relative_to(root) for root in allowed):
            skipped.append(build_skip(bookmark, path=source_path, reason="outside-allowed-roots"))
            continue
        folder = stat.S_ISDIR(mode)
        if folder and str(reference_payload.get("command") or "") in {"files", "docs"}:
            # WHY: the rows of these outputs are files: a folder of that name is not the marked evidence.
            skipped.append(build_skip(bookmark, path=source_path, reason="file-became-folder"))
            continue
        lost = not folder and not stat.S_ISREG(mode)
        lost_row = _row_of_lost_file(reference_payload, raw_path, source_path, source_cache) if lost and not withheld else None
        if lost and lost_row is None:
            skipped.append(build_skip(bookmark, path=source_path, reason="missing-or-not-file"))
            continue

        if withheld:
            skipped.append(build_skip(bookmark, path=source_path, reason=withheld))
            continue

        if folder:
            facts = _FOLDER_FACTS
        elif lost_row is not None:
            facts = _lost_file_facts(lost_row, reference_payload, source_path, source_cache)
        else:
            facts = _file_facts(source_path, reference_payload, source_cache)
            if isinstance(facts, str):
                skipped.append(build_skip(bookmark, path=source_path, reason=facts))
                continue
        if not folder and lost_row is None and (not item_path or ARCHIVED_SOURCE_SEPARATOR in item_path) and reference_payload.get("command") in ("files", "docs"):
            reference_payload["file_verification"] = _file_verification(reference_payload, snapshot_payload, facts, source_cache, member=bool(item_path))

        if reference_payload.get("command") == "compare":
            row = cited_row(reference_payload, source_cache) or {}
            checks = {}
            for side in ("left", "right"):
                prior = row.get(side)
                if not isinstance(prior, Mapping):
                    checks[side] = {"status": "unknown"}
                    continue
                current = _comparison_facts(locate(str(prior.get("path") or "")), allowed, source_path, facts)
                if prior.get("exists") is False and "exists" in current:
                    checks[side] = {"recorded_exists": False, "status": "changed" if current["exists"] else "matched"}
                else:
                    checks[side] = _check_file(prior, current)
            reference_payload["comparison_verification"] = checks

        items.append(
            {
                "bookmark_id": str(bookmark.get("bookmark_id") or ""),
                "summary": str(bookmark.get("summary") or source_path.name),
                "tags": list(bookmark.get("tags") or []),
                "note": str(bookmark.get("note") or ""),
                "review": review_payload,
                "reference": reference_payload,
                "snapshot": dict(snapshot_payload),
                "evidence": {
                    "path": str(source_path),
                    **({"item_path": item_path} if item_path else {}),
                    "name": source_path.name,
                    **facts,
                },
            }
        )

    return {
        "command": "submission-manifest",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "case_id": str(case_payload.get("case_id") or ""),
        "title": str(case_payload.get("title") or ""),
        "case": dict(case or {}),
        "hash_algorithms": list(HASH_ALGORITHMS),
        "hash_verification": {
            "scope": "submission-manifest",
            "metadata_cache_bypassed": True,
            "hash_source": "fresh-file-read",
            "note": (
                "Submission manifest hashes are always re-read from disk so a same-size "
                "metadata-preserving modification still changes the reported digest. The "
                "metadata-keyed hash cache is reserved for performance paths that do not "
                "claim fresh verification."
            ),
        },
        "options": {
            "include_all": include_all,
            "max_items": max_items,
        },
        "summary": {
            "case_bookmark_count": len(rows),
            # Bookmarks marked for the report (every bookmark with include_all);
            # a missing one is in ``skipped`` and stops the report and bundle.
            "report_candidate_count": len(items) + len(skipped),
            "hashed_item_count": sum(bool(item["evidence"]["hashes"]) for item in items),
            "folder_item_count": sum("entry_type" in item["evidence"] for item in items),
            "unhashed_item_count": sum("unhashed_reason" in item["evidence"] for item in items),
            "skipped_count": len(skipped),
            "missing_count": len(skipped),
            "total_size": sum(int(item["evidence"].get("size") or 0) for item in items),
        },
        "items": items,
        "skipped": skipped,
    }


UNHASHED_NOT_RECOVERED = "content-not-recovered"
UNHASHED_LOCKED = "cannot-be-opened"
UNHASHED_READ_ERROR = "read-error"
"""``evidence.unhashed_reason``: why an item that the report carries has no hash."""
_REFUSED = frozenset({REASON_LOCKED, REASON_PERMISSION})
# WHY: an app or browser profile is a folder of the evidence: it has no content to hash, and its times on this disk
# are those of the extraction. The record keeps the time the evidence gives.
_FOLDER_FACTS = {"entry_type": "folder", "hashes": {}, "hash_source": "none-for-a-folder"}


def _file_facts(source_path: Path, reference: Mapping[str, object], cache: dict[str, object]) -> dict[str, object] | str:
    """What the file is now, or the reason it cannot be submitted."""
    # WHY: the evidence path is already resolved and checked. Read the timestamp
    # and fresh digests from the same open file without resolving the path again.
    unhashed: dict[str, object] = {}
    try:
        with source_path.open("rb") as handle:
            stat_result = os.fstat(handle.fileno())
            hashes = hash_stream(handle)
            after = os.fstat(handle.fileno())
            if handle.tell() != stat_result.st_size or after.st_size != stat_result.st_size or after.st_mtime_ns != stat_result.st_mtime_ns:
                return "changed-while-read"
    except OSError as exc:
        # WHY: evidence completeness: one file that does not open keeps its record in the report; what a file is comes from its own row.
        try:
            stat_result, hashes = source_path.stat(), {}
        except OSError:
            return "source-unreadable"
        unhashed = {"unhashed_reason": UNHASHED_LOCKED if classify_collector_error(exc) in _REFUSED else UNHASHED_READ_ERROR}
    return {
        "size": stat_result.st_size,
        # Integer nanoseconds, not the float: 100 ns apart stays apart.
        "modified_at": unix_ns_to_iso(stat_result.st_mtime_ns),
        "modified_at_source": "fresh-stat-st_mtime_ns",
        **recorded_file_times(reference, source_path, cache),
        "hashes": hashes,
        "hash_source": "none-unreadable" if unhashed else "fresh-file-read",
        **unhashed,
    }


def _indicator_file(
    reference: dict[str, object], recorded: object, cache: dict[str, object], locate: Callable[[str], str]
) -> tuple[object, Mapping[str, object] | None]:
    """``(path, reference of its row)`` of the file to hash for the cited indicator: the first one that is still there.

    ``recorded`` (the path of the bookmark) goes before the ``sources`` of the indicator, which name files or only the
    output rows that do. ``reference.indicator_sources`` says when that file is not known to be the only one."""
    from .case import incomplete_indicator_sources, indicator_source_path

    def available(path: str, source: Mapping[str, object]) -> bool:
        found = locate(path)
        return not names_remote_or_device(found) and (Path(found).is_file() or Path(holding_file(found, source, cache, locate)).is_file())

    indicator = cited_row(reference, cache) or {}
    payload = load_reference_document(str(reference.get("file") or ""), cache) or {}
    sources = indicator.get("sources")
    paths: dict[str, Mapping[str, object]] = {}
    chosen: tuple[str, Mapping[str, object]] | None = None
    for item in sources if isinstance(sources, list) else ():
        if not isinstance(item, Mapping):
            continue
        # WHY: provenance: a moved run still names the folder of the original; its outputs lie beside the indicators output.
        name = str(item.get("output_path") or "").replace("\\", "/").rsplit("/", 1)[-1]
        folder = Path(str(reference.get("file"))).parent
        output = next((path for path in (folder / "artifacts" / name, folder / name) if name and path.is_file()), None)
        source = {"file": str(output or ""), "pointer": "/".join(str(item.get("pointer") or "").split("/")[:3])}
        path = indicator_source_path(item)
        if path in paths:
            continue
        here = path is not None and available(path, source)
        if not here:
            # WHY: provenance: a nested ``path`` can be a path that the record tells of; the row names the evidence file it came from.
            row_path = indicator_source_path(cited_row(source, cache) or {})
            if row_path and ((here := available(row_path, source)) or path is None):
                path = row_path
        if path is None:
            continue
        paths.setdefault(path, source)
        if here and chosen is None:
            chosen = path, source
    truncated = incomplete_indicator_sources(indicator, payload)
    if len(paths) > 1 or truncated:
        reference["indicator_sources"] = {"listed_file_count": len(paths), "truncated": truncated}
    if isinstance(recorded, str) and recorded and (chosen is None or available(recorded, paths.get(recorded, reference))):
        return recorded, paths.get(recorded)
    return chosen or next(iter(paths.items()), (None, reference))


def _file_verification(
    reference: Mapping[str, object], snapshot: Mapping[str, object], facts: Mapping[str, object], cache: dict[str, object], *, member: bool
) -> dict[str, object]:
    """What the run and the review recorded of the file, against the file now.

    ``changed``: another size or digest. ``unknown``: no digest was recorded, or the digest is that of the review and the
    file was written to between the run and the review. ``modified_differs`` says whether the modification time is another
    one than the run recorded (absent when it recorded none, or the run was moved)."""
    row = cited_row(reference, cache) or {}
    path = row.get("path")
    if not path or path not in (snapshot.get("path"), reference.get("recorded_path")):
        row = {}
    if member and row:
        row = _file_row_beside(reference, str(path).partition(ARCHIVED_SOURCE_SEPARATOR)[0], cache) or {}
    original = row
    if row and not member and reference.get("command") == "docs":
        original = _file_row_beside(reference, str(path), cache) or row
    saved = "" if member else str(snapshot.get("hash") or "").strip().lower()
    return _check_file({**original, "size": row.get("size", original.get("size"))}, facts, saved, moved=bool(reference.get("recorded_path")))


def _comparison_facts(
    path: str, allowed: Sequence[Path], submitted: Path, facts: Mapping[str, object]
) -> Mapping[str, object]:
    """Read a comparison input only within the same evidence roots as the submitted file; ``exists`` tells whether one is there."""
    if not path or (names_remote_or_device(path) and not any(lexically_within(path, str(root)) for root in allowed)):
        return {}
    try:
        source = Path(path).expanduser().resolve()
        if source == submitted:
            return {**facts, "exists": True}
        if not any(source.is_relative_to(root) for root in allowed):
            return {}
        if not source.is_file():
            return {"exists": source.exists()}
        current = _file_facts(source, {}, {})
        return {**(current if isinstance(current, Mapping) else {}), "exists": True}
    except (OSError, RuntimeError, ValueError):
        return {}


def _check_file(
    original: Mapping[str, object], facts: Mapping[str, object], saved: str = "", *, moved: bool = False
) -> dict[str, object]:
    from .case_db.database.run_rows import recorded_candidate_hashes

    recorded = recorded_candidate_hashes(original)
    fresh = facts.get("hashes") if isinstance(facts.get("hashes"), Mapping) else {}
    size = original.get("size")
    resized = isinstance(size, int) and isinstance(facts.get("size"), int) and size != facts["size"]
    comparison: dict[str, object] = {"recorded_size": size, "status": "changed" if resized else "unknown"}
    # WHY: evidence: copying a finished run to another place can give every file a new time.
    if original.get("source_file_mtime") and not moved:
        comparison["modified_differs"] = original["source_file_mtime"] != facts.get("modified_at")
    for algorithm, length in (("sha256", 64), ("sha1", 40), ("md5", 32)):
        prior = (recorded.get(algorithm) or saved).lower()
        if len(prior) != length or not all(c in "0123456789abcdef" for c in prior):
            continue
        current = fresh.get(algorithm)
        since_run = algorithm in recorded
        comparison.update(algorithm=algorithm, reviewed=prior, current=current, recorded_by="run" if since_run else "review")
        if current and prior != current:
            comparison["status"] = "changed"
        elif current and not resized and (since_run or not comparison.get("modified_differs")):
            comparison["status"] = "matched"
        break
    return comparison


def _row_of_lost_file(
    reference: Mapping[str, object], raw_path: str, source_path: Path, cache: dict[str, object]
) -> Mapping[str, object] | None:
    """The cited row of a deleted file of which the run found the name, size and times but no content.

    ``None`` for every other file that is not there: evidence that was moved or replaced still stops the report."""
    verification = reference.get("row_verification")
    status = verification.get("status") if isinstance(verification, Mapping) else None
    row = cited_row(reference, cache) if status in {"verified", "pointer-corrected", "no-row-digest"} else None
    path = row.get("path") if row is not None else None
    if row is None or not isinstance(path, str) or path not in (raw_path, reference.get("recorded_path"), str(source_path)):
        return None
    if "is_deleted" not in row:
        row = _file_row_beside(reference, path, cache) or row
    recovery = row.get("recovery")
    if row.get("is_deleted") is not True or not isinstance(recovery, Mapping) or recovery.get("recovered_size") != 0:
        return None
    return row


def _lost_file_facts(
    row: Mapping[str, object], reference: Mapping[str, object], source_path: Path, cache: dict[str, object]
) -> dict[str, object]:
    size = row["recovery"].get("original_size")  # type: ignore[attr-defined]
    return {
        **({"size": size} if isinstance(size, int) else {}),
        **recorded_file_times(reference, source_path, cache),
        "hashes": {},
        "hash_source": "none-content-not-recovered",
        "unhashed_reason": UNHASHED_NOT_RECOVERED,
    }


def verify_reference_row(reference: dict[str, object], cache: dict[str, object]) -> str | None:
    """Re-check the cited output row right before submission.

    A bookmark stores the pointer *and* the SHA-256 of the row it was made on.
    Regenerating the output (an earlier source added to the timeline) shifts
    rows, so the pointer alone may now cite another row. The saved digest is
    the identity: the pointer is kept when its row still matches, corrected
    when exactly one row of the document matches, and the bookmark is withheld
    (returned reason) when the row is gone or cannot be told apart.
    ``reference`` gains a ``row_verification`` record of what was checked.
    """
    # WHY: function-local, because ``case`` imports the artifact collectors, which import this module.
    from . import case as case_rows

    expected = reference.get("row_sha256")
    pointer = reference.get("pointer")
    if not isinstance(expected, str) or not expected or not isinstance(pointer, str):
        reference["row_verification"] = {"status": "no-row-digest"}
        return None
    raw_file = reference.get("file")
    payload = load_reference_document(raw_file, cache) if isinstance(raw_file, str) and raw_file else None
    if payload is None:
        reference["row_verification"] = {"status": "reference-file-unavailable"}
        return "reference-file-unavailable"
    command = str(payload.get("command") or reference.get("command") or "")
    try:
        current = case_rows.resolve_case_source_row(payload, source_command=command, source_pointer=pointer)
    except case_rows.CaseBookmarkError:
        current = None
    if current is not None and case_rows.source_row_sha256(current) == expected:
        reference["row_verification"] = {"status": "verified", "row_sha256_matches": True}
        return None
    matches = matching_row_pointers(payload, command=command, pointer=pointer, expected=expected)
    if len(matches) == 1:
        reference["pointer"] = matches[0]
        reference["row_verification"] = {
            "status": "pointer-corrected",
            "row_sha256_matches": True,
            "saved_pointer": pointer,
        }
        return None
    status = "reference-row-ambiguous" if matches else "reference-row-not-found"
    reference["row_verification"] = {"status": status, "row_sha256_matches": False, "saved_pointer": pointer}
    return status


def holding_file(
    raw_path: str, reference: Mapping[str, object], cache: dict[str, object], locate: Callable[[str], str]
) -> str:
    """The file on disk that holds the item ``raw_path`` names (``kim.pst::folder/0x8044``, ``a.exe:Zone.Identifier``)."""
    container, separator, _member = raw_path.partition(ARCHIVED_SOURCE_SEPARATOR)
    if separator:
        return container
    row = cited_row(reference, cache)
    details = row.get("details") if row is not None else None
    source = details.get("source_path") if isinstance(details, Mapping) else None
    return locate(source) if isinstance(source, str) else ""


def cited_row(reference: Mapping[str, object], cache: dict[str, object]) -> Mapping[str, object] | None:
    """The output row ``reference`` points at, or ``None`` when it cannot be read."""
    # WHY: function-local, because ``case`` imports the artifact collectors, which import this module.
    from . import case as case_rows

    raw_file, pointer = reference.get("file"), reference.get("pointer")
    if not isinstance(raw_file, str) or not raw_file or not isinstance(pointer, str):
        return None
    payload = load_reference_document(raw_file, cache)
    if payload is None:
        return None
    command = str(payload.get("command") or reference.get("command") or "")
    try:
        return case_rows.resolve_case_source_row(payload, source_command=command, source_pointer=pointer)
    except case_rows.CaseBookmarkError:
        return None


def load_reference_document(raw_file: str, cache: dict[str, object]) -> Mapping[str, object] | None:
    if raw_file not in cache:
        try:
            loaded = json.loads(Path(raw_file).expanduser().read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and loaded.get("records_path"):
                loaded["records_path"] = str(resolve_records_path(loaded, Path(raw_file)))
        except (OSError, ValueError):
            loaded = None
        cache[raw_file] = loaded if isinstance(loaded, Mapping) else None
    document = cache[raw_file]
    return document if isinstance(document, Mapping) else None


def matching_row_pointers(payload: Mapping[str, object], *, command: str, pointer: str, expected: str) -> list[str]:
    """Every pointer of the same shape (collection index, same nested path)
    whose row hashes to ``expected``. The collection is the pointer's own:
    the source's primary rows or one of its extra row arrays
    (``case.CASE_SOURCE_EXTRA_ROWS``: files inventory, the docs listing, IOC
    scanner hits)."""
    from . import case as case_rows

    return [
        candidate_pointer for candidate_pointer, row in iter_reference_rows(payload, command=command, pointer=pointer)
        if case_rows.source_row_sha256(row) == expected
    ]


def iter_reference_rows(
    payload: Mapping[str, object], *, command: str, pointer: str
) -> Iterator[tuple[str, Mapping[str, object]]]:
    """Citable rows in the pointer's collection, at the same nested path."""
    from . import case as case_rows

    primary = case_rows.CASE_SOURCE_ROWS.get(command)
    allowed = (primary, *case_rows.CASE_SOURCE_EXTRA_ROWS.get(command, ())) if primary else ()
    parts = pointer.split("/")
    if len(parts) < 3 or parts[1] not in allowed:
        return
    collection_name = parts[1]
    nested = "/" + "/".join(parts[3:]) if len(parts) > 3 else ""
    if command == "artifacts" and payload.get("records_path"):
        rows: Sequence[object] | Iterator[dict[str, object]] = iter_payload_records(payload)
    else:
        collection = payload.get(collection_name)
        rows = collection if isinstance(collection, list) else []
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            continue
        candidate: object = row
        if nested:
            try:
                candidate = case_rows.resolve_json_pointer(row, nested)
            except case_rows.CaseBookmarkError:
                continue
        if isinstance(candidate, Mapping):
            yield "/".join([*parts[:2], str(index), *parts[3:]]), candidate


MODIFIED_AT_LABELS = {
    "acquisition-copy": "수집 사본 파일 수정 시각(원본 아님)",
    "original-filesystem": "원본 파일 수정 시각(제출 시 확인)",
    "unrecorded": "파일 수정 시각(제출 시 확인, 원본·사본 여부 기록 없음)",
}


def _recorded_deletion(row: Mapping[str, object]) -> dict[str, object]:
    """``deleted_file`` of an evidence file the run recovered after its deletion."""
    if row.get("is_deleted") is not True:
        return {}
    recovery = row.get("recovery")
    facts = recovery if isinstance(recovery, Mapping) else {}
    limits = facts.get("limitations")
    return {
        "deleted_file": {
            "original_path": facts.get("original_relative_path") or None,
            "limits": [str(item) for item in limits] if isinstance(limits, list) else [],
        }
    }


def recorded_incomplete_copy(row: Mapping[str, object]) -> dict[str, object]:
    """``incomplete_copy`` of a file the extraction could not copy in full (``files.apply_incomplete_copy``)."""
    recovery = row.get("recovery")
    if not isinstance(recovery, Mapping) or "listing_size" not in recovery or not recovery.get("content_status"):
        return {}
    listed = recovery["listing_size"]
    return {"incomplete_copy": {"original_size": listed if isinstance(listed, int) else None, "reason": str(recovery["content_status"])}}


def _output_of_run(reference: Mapping[str, object], name: str) -> str:
    """The output ``name`` of the run whose output is cited: beside it, or above it for a collector's (``artifacts/``) or an analysis's row."""
    folders = Path(str(reference.get("file") or "")).parents
    return str(next((folder / name for folder in folders[:3] if (folder / name).is_file()), name))


def _file_row_beside(reference: Mapping[str, object], path: str, cache: dict[str, object]) -> Mapping[str, object] | None:
    """The row of the file ``path`` in the files output beside the cited output: a document row holds neither the
    original's times nor whether it was deleted."""
    files_output = _output_of_run(reference, "rapidtriage-files.json")
    key = f"{files_output}#by-path"
    if key not in cache:
        payload = load_reference_document(files_output, cache) or {}
        rows = [row for name in ("inventory", "candidates") for row in payload.get(name) or [] if isinstance(row, Mapping)]  # type: ignore[attr-defined]
        cache[key] = {row.get("path"): row for row in rows}
    return cache[key].get(path)  # type: ignore[attr-defined]


def document_row_beside(reference: Mapping[str, object], path: str, cache: dict[str, object]) -> Mapping[str, object] | None:
    """The row of the file ``path`` in the documents output beside the cited output: only it says whether the text could be read."""
    docs_output = _output_of_run(reference, "rapidtriage-docs.json")
    key = f"{docs_output}#by-path"
    if key not in cache:
        payload = load_reference_document(docs_output, cache) or {}
        rows = payload.get("candidates") or []
        cache[key] = {row.get("path"): row for row in rows if isinstance(row, Mapping)}  # type: ignore[attr-defined]
    return cache[key].get(path)  # type: ignore[attr-defined]


# WHY: a picture or shortcut cited from the file list has only its size, times and digests there; the row that the
# collector made of the same file says whether its content could be read.
_COLLECTORS_BY_SUFFIX = {
    **dict.fromkeys((".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".heic", ".heif"), "media-image"),
    ".lnk": "recent-files",
}


def collector_row_beside(reference: Mapping[str, object], path: str, cache: dict[str, object]) -> Mapping[str, object] | None:
    """The row the picture or shortcut collector made of the file ``path``; only it says whether the content could be read."""
    kind = _COLLECTORS_BY_SUFFIX.get(Path(path).suffix.lower())
    if kind is None:
        return None
    output = _output_of_run(reference, f"artifacts/rapidtriage-artifacts-{kind}.json")
    key = f"{output}#by-path"
    if key not in cache:
        payload = load_reference_document(output, cache) or {}
        cache[key] = {row.get("path"): row for row in payload.get("artifacts") or () if isinstance(row, Mapping)}  # type: ignore[attr-defined]
    return cache[key].get(path)  # type: ignore[attr-defined]


def recorded_file_times(reference: Mapping[str, object], source_path: Path, cache: dict[str, object]) -> dict[str, object]:
    """What the submitted file's own mtime is, the original mtime the run recorded for it, and whether it was deleted
    or not copied in full.

    ``evidence.modified_at`` is a stat of the file at ``source_path`` now. For an extracted copy
    that is the copy's host time, not the evidence time. The cited output row (only once
    :func:`verify_reference_row` matched its digest, and only when it describes this very file)
    says which: its ``time_origin`` (files) or ``modified_at_origin`` (docs), and the original
    filesystem time it kept as ``fs_modified_at`` (core/files.py).
    """
    subject = "unrecorded"
    original: str | None = None
    original_origin: str | None = None
    original_zone: object = None
    deletion: dict[str, object] = {}
    verification = reference.get("row_verification")
    status = verification.get("status") if isinstance(verification, Mapping) else None
    row = cited_row(reference, cache) if status in {"verified", "pointer-corrected"} else None
    row_path = row.get("path") if row is not None else None
    if isinstance(row_path, str) and names_remote_or_device(row_path) and not lexically_within(row_path, source_path.anchor):
        row_path = None
    # WHY: the output row of a moved run still names the place the evidence copy was written to.
    cited = isinstance(row_path, str) and (
        row_path == reference.get("recorded_path") or Path(row_path).expanduser().resolve() == source_path
    )
    if row is not None and cited:
        if "time_origin" not in row:
            row = _file_row_beside(reference, str(row_path), cache) or row
        deletion = {**_recorded_deletion(row), **recorded_incomplete_copy(row)}
        time_origin = str(row.get("time_origin") or row.get("modified_at_origin") or "")
        if time_origin == "filesystem":
            subject = "original-filesystem"
        elif time_origin in {"acquisition-copy", "listing"}:
            subject = "acquisition-copy"
        fs_modified = row.get("fs_modified_at")
        if subject != "unrecorded" and isinstance(fs_modified, str) and fs_modified:
            original = fs_modified
            original_zone = row.get("fs_timezone")
            # WHY: core/files.py fills fs_* of a copy only from an image listing (fls/MFT); a
            # filesystem-origin row took them from the original's own stat timestamp.
            original_origin = "filesystem" if subject == "original-filesystem" else "listing"
    elif row is not None and isinstance(row_path, str):
        # WHY: for evidence inside another file (a member of a ZIP, a mail) only the loss of the file that holds it bears on the item.
        holder = _file_row_beside(reference, row_path.partition(ARCHIVED_SOURCE_SEPARATOR)[0], cache)
        if holder is not None and Path(str(holder["path"])).name == source_path.name:
            deletion = recorded_incomplete_copy(holder)
    return {
        "modified_at_subject": subject,
        "modified_at_label": MODIFIED_AT_LABELS[subject],
        "original_modified_at": original,
        "original_modified_at_origin": original_origin,
        **({"original_modified_at_timezone": original_zone} if original_zone else {}),
        **deletion,
    }


def compute_hashes(path: Path) -> dict[str, str]:
    """Metadata-cache-backed hashing for performance paths only.

    Callers that claim fresh integrity or submission verification must use
    ``compute_hashes_fresh`` instead so metadata-preserving modifications are
    never masked by a cached digest.
    """
    return compute_hashes_cached(path)


def build_skip(bookmark: Mapping[str, object], *, reason: str, path: Path | None = None) -> dict[str, object]:
    snapshot = bookmark.get("snapshot")
    snapshot_payload = snapshot if isinstance(snapshot, Mapping) else {}
    raw_path = str(path) if path is not None else str(snapshot_payload.get("path") or "")
    return {
        "bookmark_id": str(bookmark.get("bookmark_id") or ""),
        "summary": str(bookmark.get("summary") or ""),
        "note": str(bookmark.get("note") or ""),
        "path": raw_path,
        "reason": reason,
    }


SKIP_REASON_LABELS = {
    "max-items": "최대 항목 수 초과",
    "no-source-path": "원본 파일 경로가 없음",
    "outside-allowed-roots": "허용된 증거 루트 밖",
    "missing-or-not-file": "원본이 파일이 아니거나 없음",
    "changed-while-read": "해시를 계산하는 동안 파일 크기가 바뀜(파일을 쓰는 프로그램을 닫고 다시 생성)",
    "file-became-folder": "파일로 기록된 경로에 지금은 같은 이름의 폴더가 있음",
    "source-unreadable": "원본 파일을 읽을 수 없어 해시를 확인하지 못함",
    "review-mark-row-not-found": "검토 표시의 행을 이 처리 작업 산출물에서 찾을 수 없음",
    "review-mark-not-citable": "분석 결과 행은 제출 항목으로 인용할 수 없음",
    "review-mark-source-unreadable": "검토 표시가 가리키는 산출물을 읽을 수 없음",
}


def missing_submission_message(manifest: Mapping[str, object]) -> str | None:
    """Korean refusal naming every report candidate the manifest could not carry, or ``None``."""
    skipped = [item for item in manifest.get("skipped") or [] if isinstance(item, Mapping)]
    if not skipped:
        return None
    summary = manifest.get("summary") if isinstance(manifest.get("summary"), Mapping) else {}
    total = int(summary.get("report_candidate_count") or len(skipped))
    lines = [
        f"보고서 포함으로 지정된 {total}건 중 {len(skipped)}건을 제출물에 넣을 수 없어 생성하지 않았습니다. "
        "아래 항목을 고치거나 보고서 포함을 해제한 뒤 다시 생성하세요."
    ]
    for item in skipped:
        reason = str(item.get("reason") or "")
        line = f"- {item.get('bookmark_id') or ''} {item.get('summary') or ''}"
        if item.get("note"):
            line += f" (메모: {item.get('note')})"
        line += f": {SKIP_REASON_LABELS.get(reason, reason)}"
        if item.get("path"):
            line += f" — {item.get('path')}"
        lines.append(line)
    return "\n".join(lines)
