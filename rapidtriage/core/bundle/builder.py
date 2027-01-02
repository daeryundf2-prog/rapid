"""Writes the submission bundle folder and its archive."""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import stat
import zipfile
from collections.abc import Mapping, Sequence
from functools import partial
from pathlib import Path

from ..audit import keep_previous_version
from ..case import load_case_payload
from ..case_report import (
    build_case_report_markdown,
    template_items,
    write_case_report_exports,
)
from ..docs import write_result
from ..evidence_text import PLAIN_ERRORS
from ..hash_cache import compute_hashes_fresh
from ..local_paths import path_within
from ..moved_run import evidence_locator
from ..report_run_record import mapping, rows
from ..reported_files import FileLookup, files_beside, list_bytes, reported_files
from ..review_submission import split_earlier
from ..run_summary_file import RECEIVED_KEY
from ..submission import (
    REPORT_MAX_ITEMS,
    bookmarks_here,
    build_submission_manifest,
    case_identity,
    missing_submission_message,
)
from .constants import BUNDLE_CONTENT_NOTE, BUNDLE_MEMBERS, FILE_LIST_CSV, BundleError
from .court_exhibit import build_court_exhibit_index
from .readiness import build_submission_readiness_matrix
from .reviewer_html import render_reviewer_html
from .tamper_evident import build_tamper_evident_audit_bundle


def _member_manifest(
    manifest: Mapping[str, object],
    submission_readiness: Mapping[str, object],
    *,
    attribution: Mapping[str, str],
    output_dir: Path,
    zip_path: Path,
    bundle_manifest_path: Path,
    court_exhibit_path: Path,
    outputs: Mapping[str, str],
    member_hashes: Mapping[str, Mapping[str, object]],
) -> dict[str, object]:
    """The manifest stored inside the archive, which cannot carry the archive's own hash.

    ``member_hashes`` covers every other member, so ``rapidtriage verify`` can tell a changed,
    missing or added file from the archive alone."""
    summary = manifest.get("summary") if isinstance(manifest.get("summary"), Mapping) else {}
    return {
        "command": "bundle-member-manifest",
        "manifest_role": "in-archive-member",
        "manifest_scope": "pre-archive-member-list",
        "archive_hash_policy": "detached-external-manifest-only",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        **attribution,
        "case_id": manifest.get("case_id", ""),
        "case": manifest.get("case", {}),
        "output_dir": str(output_dir),
        "archive": str(zip_path),
        "archive_hashes": {},
        "archive_hashes_status": "omitted-from-zip-to-avoid-self-referential-hash",
        "external_authoritative_manifest": str(bundle_manifest_path),
        "summary": {
            "hashed_item_count": summary.get("hashed_item_count", 0),
            "skipped_count": summary.get("skipped_count", 0),
        },
        "outputs": outputs,
        "member_hashes": member_hashes,
        "submission_readiness_matrix_hash": submission_readiness["matrix_hash"],
        "submission_readiness_state": {
            "profile_version": submission_readiness["profile_version"],
            "ready_for_court_report": submission_readiness["ready_for_court_report"],
            "external_evidence_required": submission_readiness["external_evidence_required"],
            "blockers": submission_readiness["blockers"],
            "archive_hash_scope": "detached-external-manifest-only",
        },
        "custody_note": BUNDLE_CONTENT_NOTE,
        "court_exhibit_package": {
            "index": str(court_exhibit_path),
            "status": "review-package-ready",
            "note": "Use the exhibit index with the archive SHA256; no evidence file is inside this bundle.",
        },
    }


def bundle_member_hashes(paths: Sequence[Path]) -> dict[str, dict[str, object]]:
    """SHA-256 and size of each bundle file, read from disk now, by archive member name."""
    return {
        path.name: {"sha256": compute_hashes_fresh(path, algorithms=("sha256",))["sha256"], "size": path.stat().st_size}
        for path in paths
    }


def archive_sha256_path(archive: Path) -> Path:
    """The detached ``<archive>.sha256`` beside the archive (``sha256sum`` format)."""
    return archive.with_name(f"{archive.name}.sha256")


def recorded_archive_sha256(archive: Path) -> str | None:
    """The SHA-256 recorded when ``archive`` was built (``None`` for a bundle without the ``.sha256`` file)."""
    try:
        digest = archive_sha256_path(archive).read_text(encoding="utf-8").split(maxsplit=1)[0]
    except (OSError, UnicodeDecodeError, IndexError):
        return None
    return digest if len(digest) == 64 else None


def _check_bundle_paths(
    manifest: Mapping[str, object], case_json: Path, output_dir: Path, zip_path: Path, sidecar_path: Path, history_dir: Path | None
) -> None:
    if output_dir.exists() and not output_dir.is_dir():
        raise BundleError("번들 폴더 자리에 파일이 있습니다. 다른 출력 폴더를 지정하세요.")
    if zip_path.is_dir() or sidecar_path.is_dir():
        raise BundleError("번들 파일 자리에 폴더가 있습니다. 다른 출력 폴더를 지정하세요.")
    targets = {zip_path, sidecar_path, *(output_dir / name for name, _ in BUNDLE_MEMBERS)}
    # Writing through a link can change a file anywhere inside a selected evidence folder.
    # With history, the old links themselves are moved away before writing.
    existing = []
    for target in targets:
        try:
            info = target.lstat()
        except FileNotFoundError:
            continue
        if history_dir is None and (stat.S_ISLNK(info.st_mode) or info.st_nlink > 1):
            raise BundleError("번들 파일이 다른 파일과 연결되어 있습니다. 다른 출력 폴더를 지정하세요.")
        existing.append(target.stat() if stat.S_ISLNK(info.st_mode) and target.exists() else info)
    sources = {case_json}
    for item in rows(manifest.get("items")):
        evidence = mapping(item.get("evidence"))
        source = Path(str(evidence["path"]))
        sources.add(source)
        if evidence.get("entry_type") == "folder" and any(
            path_within(str(folder), str(source)) for folder in (output_dir, history_dir) if folder
        ):
            raise BundleError("증거 폴더 안에 번들을 저장할 수 없습니다. 다른 출력 폴더를 지정하세요.")
    if history_dir is not None and output_dir.exists():
        # The move takes every file below the old folder, including files outside the bundle.
        if any(path_within(str(parent), str(output_dir)) for parent in {source.parent for source in sources}):
            raise BundleError("이전 번들을 옮기면 사건 기록이나 증거도 이동합니다. 다른 출력 폴더를 지정하세요.")
    for source in sources:
        if source in targets:
            raise BundleError("번들 저장 위치가 사건 기록이나 증거와 겹칩니다. 다른 출력 폴더를 지정하세요.")
        if existing and source.exists():
            info = source.stat()
            if any(os.path.samestat(info, target) for target in existing):
                raise BundleError("번들 파일과 사건 기록 또는 증거가 같은 파일입니다. 다른 출력 폴더를 지정하세요.")


def build_submission_bundle(
    *,
    case_json: Path,
    output_dir: Path,
    allowed_roots: Sequence[Path],
    include_all: bool = False,
    max_items: int = REPORT_MAX_ITEMS,
    title: str | None = None,
    case_payload: Mapping[str, object] | None = None,
    generated_by: str | None = None,
    history_dir: Path | None = None,
    run_summary: Mapping[str, object] | None = None,
    run_audit: Mapping[str, object] | None = None,
    report_details: Mapping[str, object] | None = None,
    intake_evidence: Mapping[str, object] | None = None,
    acquisitions: Sequence[Mapping[str, object]] = (),
    file_lookup: FileLookup | None = None,
) -> dict[str, object]:
    """Reviewer bundle of the case's report candidates.

    ``case_payload`` is the review payload to submit when it is not only the
    case JSON (a run's bookmarks plus its case-DB review marks); ``case_json``
    is read otherwise and recorded either way. A report candidate the
    manifest cannot carry stops the bundle (:class:`BundleError`).

    ``run_summary`` and ``run_audit`` are the records of the run the evidence came from; without
    them the report states tool, source and processing limits as unknown. ``report_details``,
    ``intake_evidence`` and ``acquisitions`` fill the report cover and the evidence table (:func:`build_case_report_markdown`).
    ``file_lookup`` finds the file list rows of the items; without it they are read from the file list of the run.

    ``generated_by`` (the web server's actor) is recorded in the bundle audit and
    manifests. With ``history_dir`` an existing bundle folder and archive move into
    ``history_dir/<UTC time>/`` first (the result's ``previous_version``) instead of
    being overwritten."""
    case_json = case_json.expanduser().resolve()
    output_dir = output_dir.expanduser().resolve()
    if case_payload is None:
        case_payload = split_earlier(bookmarks_here(load_case_payload(case_json), run_summary or {}))
    manifest = build_submission_manifest(
        case_payload,
        allowed_roots=allowed_roots,
        include_all=include_all,
        max_items=max_items,
        locate=evidence_locator(run_summary) if run_summary else str,
        case=case_identity(report_details, intake_evidence),
    )
    missing = missing_submission_message(manifest, received=bool(run_summary and run_summary.get(RECEIVED_KEY)))
    if missing:
        raise BundleError(missing)
    zip_path = output_dir.with_name(f"{output_dir.name}.zip")
    sidecar_path = archive_sha256_path(zip_path)
    _check_bundle_paths(manifest, case_json, output_dir, zip_path, sidecar_path, history_dir)
    previous_version = (
        keep_previous_version([output_dir, zip_path, sidecar_path], history_dir, move=True) if history_dir else None
    )
    attribution = {"generated_by": generated_by} if generated_by else {}
    output_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = output_dir / "rapidtriage-submission-manifest.json"
    selected_path = output_dir / "rapidtriage-selected-evidence.json"
    report_path = output_dir / "rapidtriage-case-report.md"
    reviewer_path = output_dir / "rapidtriage-reviewer.html"
    audit_path = output_dir / "rapidtriage-bundle-audit.json"
    bundle_manifest_path = output_dir / "rapidtriage-bundle-manifest.json"
    court_exhibit_path = output_dir / "rapidtriage-court-exhibit-index.json"
    tamper_audit_path = output_dir / "rapidtriage-tamper-evident-audit-bundle.json"
    submission_readiness_path = output_dir / "rapidtriage-submission-readiness.json"

    write_result(manifest, manifest_path)
    selected = build_selected_evidence_list(manifest)
    write_result(selected, selected_path)
    details = {**(report_details or {}), "title": title}
    items = template_items(manifest, run_summary or {}, None)
    listed = reported_files(items, manifest, run_summary or {}, file_lookup or files_beside(_files_output(run_summary)))
    file_lists = {suffix: list_bytes(listed, suffix, output_dir) for suffix in ("xlsx", "csv")}
    csv_path = output_dir / FILE_LIST_CSV
    csv_path.write_bytes(file_lists["csv"])
    report_markdown = build_case_report_markdown(
        run_summary=run_summary or {},
        run_audit=run_audit,
        case_payload=case_payload,
        submission_manifest=manifest,
        metadata=details,
        intake_evidence=intake_evidence,
        acquisitions=acquisitions,
        attachments=BUNDLE_MEMBERS,
        attachments_note=BUNDLE_CONTENT_NOTE,
        items=items,
        attachment_hashes={report_path.with_suffix(f".{suffix}").name: hashlib.sha256(data).hexdigest() for suffix, data in file_lists.items()},
    )
    report_exports = write_case_report_exports(report_markdown, report_path, generated_by=generated_by, file_list=file_lists["xlsx"])
    reviewer_path.write_text(render_reviewer_html(manifest, run_summary or {}), encoding="utf-8", errors=PLAIN_ERRORS)
    outputs = {
        "manifest": str(manifest_path),
        "selected_evidence": str(selected_path),
        "report": report_exports["md"],
        "report_html": report_exports["html"],
        "report_docx": report_exports["docx"],
        "report_pdf": report_exports["pdf"],
        "report_file_list": report_exports["xlsx"],
        "report_file_list_csv": str(csv_path),
        "report_export_manifest": report_exports["manifest"],
        "reviewer": str(reviewer_path),
        "court_exhibit_index": str(court_exhibit_path),
        "tamper_evident_audit_bundle": str(tamper_audit_path),
        "submission_readiness": str(submission_readiness_path),
    }
    audit = {
        "command": "bundle",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        **attribution,
        "case_json": str(case_json),
        "output_dir": str(output_dir),
        "allowed_roots": [str(root.expanduser().resolve()) for root in allowed_roots],
        "integrity_note": "The bundle archive hash is stored in rapidtriage-bundle-manifest.json after ZIP creation.",
        "outputs": {**outputs, "bundle_manifest": str(bundle_manifest_path)},
    }
    write_result(audit, audit_path)
    review_outputs = [
        ("submission_manifest", manifest_path),
        ("selected_evidence", selected_path),
        ("report_markdown", Path(report_exports["md"])),
        ("report_html", Path(report_exports["html"])),
        ("report_docx", Path(report_exports["docx"])),
        ("report_pdf", Path(report_exports["pdf"])),
        ("report_file_list", Path(report_exports["xlsx"])),
        ("report_file_list_csv", csv_path),
        ("report_export_manifest", Path(report_exports["manifest"])),
        ("reviewer_html", reviewer_path),
    ]
    court_exhibit_index = build_court_exhibit_index(
        manifest=manifest,
        selected=selected,
        output_paths=[
            *review_outputs,
            ("bundle_audit", audit_path),
        ],
    )
    write_result(court_exhibit_index, court_exhibit_path)
    tamper_audit_bundle = build_tamper_evident_audit_bundle(
        output_paths=[
            *review_outputs,
            ("court_exhibit_index", court_exhibit_path),
            ("bundle_audit", audit_path),
        ],
    )
    write_result(tamper_audit_bundle, tamper_audit_path)
    build_readiness = partial(
        build_submission_readiness_matrix,
        manifest=manifest,
        selected=selected,
        report_exports=report_exports,
        court_exhibit_index=court_exhibit_index,
        tamper_audit_bundle=tamper_audit_bundle,
        archive_path=zip_path,
        bundle_manifest_path=bundle_manifest_path,
    )
    submission_readiness = build_readiness(archive_hashes={})
    write_result(submission_readiness, submission_readiness_path)
    members = [
        *(path for _, path in review_outputs),
        court_exhibit_path,
        tamper_audit_path,
        submission_readiness_path,
        audit_path,
    ]
    preliminary_manifest = _member_manifest(
        manifest,
        submission_readiness,
        attribution=attribution,
        output_dir=output_dir,
        zip_path=zip_path,
        bundle_manifest_path=bundle_manifest_path,
        court_exhibit_path=court_exhibit_path,
        outputs=audit["outputs"] | {"audit": str(audit_path), "archive": str(zip_path)},
        member_hashes=bundle_member_hashes(members),
    )
    write_result(preliminary_manifest, bundle_manifest_path)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in (*members, bundle_manifest_path):
            archive.write(path, path.name)
    integrity = compute_hashes_fresh(zip_path)
    sidecar_path.write_text(f"{integrity['sha256']}  {zip_path.name}\n", encoding="utf-8", newline="\n")
    submission_readiness = build_readiness(archive_hashes=integrity)
    write_result(submission_readiness, submission_readiness_path)
    bundle_manifest = {
        **preliminary_manifest,
        "command": "bundle",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "case_id": manifest.get("case_id", ""),
        "output_dir": str(output_dir),
        "archive": str(zip_path),
        "archive_hashes": integrity,
        "archive_hashes_status": "computed-after-zip-creation",
        # WHY: the readiness file was rewritten with the archive digest, so the folder needs its own member hashes.
        "member_hashes": bundle_member_hashes(members),
        "outputs": {
            **outputs,
            "audit": str(audit_path),
            "bundle_manifest": str(bundle_manifest_path),
            "archive": str(zip_path),
            "archive_sha256": str(sidecar_path),
        },
        "submission_readiness_matrix_hash": submission_readiness["matrix_hash"],
        "submission_readiness_matrix": submission_readiness,
        "detached_signature_slots": submission_readiness["detached_signature_slots"],
        "source_hash_completeness": submission_readiness["source_hash_completeness"],
        "report_reproducibility_profile": submission_readiness["report_reproducibility_profile"],
        "citation_external_verification": submission_readiness["citation_external_verification"],
    }
    write_result(bundle_manifest, bundle_manifest_path)
    if history_dir is not None:
        return {**bundle_manifest, "previous_version": str(previous_version) if previous_version else None}
    return bundle_manifest


def _files_output(run_summary: Mapping[str, object] | None) -> Path | None:
    recorded = mapping((run_summary or {}).get("outputs")).get("files")
    path = Path(evidence_locator(run_summary)(str(recorded))) if run_summary and recorded else None
    return path if path is not None and path.is_file() else None


def build_selected_evidence_list(manifest: Mapping[str, object]) -> dict[str, object]:
    items = manifest.get("items") if isinstance(manifest.get("items"), list) else []
    selected = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        evidence = item.get("evidence") if isinstance(item.get("evidence"), Mapping) else {}
        review = item.get("review") if isinstance(item.get("review"), Mapping) else {}
        selected.append(
            {
                "bookmark_id": item.get("bookmark_id", ""),
                "summary": item.get("summary", ""),
                "path": evidence.get("path", ""),
                "size": evidence.get("size", 0),
                "hashes": evidence.get("hashes", {}),
                "review": review,
                "tags": item.get("tags", []),
                "note": item.get("note", ""),
                "reference": item.get("reference", {}),
                "modified_at": evidence.get("modified_at", ""),
                "hash_status": "hashed" if evidence.get("hashes") else "missing",
            }
        )
    return {
        "command": "selected-evidence",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "items": selected,
    }
