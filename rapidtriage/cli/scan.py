"""Document, file, and artifact scan subcommand handlers."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ..artifacts.email_external import (
    EmailExternalParserError,
    run_email_external_parse,
)
from ..artifacts.media import MediaImageProvider
from ..core.artifacts import media_hash_audit_files
from ..core.audit import audit_path_for, write_audit_record
from ..core.compare import CompareError, compare_many_paths, compare_paths
from ..core.docs import build_manifest, run_docs_search, write_result
from ..core.docs.archive_members import split_member_path
from ..core.e01_lazy import left_without_content
from ..core.extract import (
    DEFAULT_EXTRACT_MANIFEST_NAME,
    ExtractError,
    build_destination_relative_path,
    run_extract,
)
from ..core.files import FileScanError, build_known_good_index_payload, run_files_scan
from ..core.input_root import resolve_input_root
from ..core.local_paths import output_conflicts
from ..core.textnorm import normalize_search_text
from .helpers import check_output_paths, checked_audit_path, print_json, resolved_path


def _manifest_media_audit(manifest):
    for provider in manifest["providers"]:
        if provider["name"] == MediaImageProvider.name:
            return media_hash_audit_files(provider)
    return []


def handle_docs(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        root = resolved_path(args.root)
        input_root = resolve_input_root(root, kind=getattr(args, "input_kind", None))
        output = resolved_path(args.output)
        profile = args.media_hash_profile or "evidence"
        manifest = build_manifest(input_root, [normalize_search_text(k) for k in args.keyword], media_hash_profile=profile)
        payload = run_docs_search(
            root,
            args.keyword,
            limit=args.limit,
            input_kind=args.input_kind,
            rule_set=rule_set,
            manifest=manifest,
        )
        audit_output = checked_audit_path(parser, output, root)
        write_result(payload, output)
        write_audit_record(
            audit_output,
            command="docs",
            media_hash_files=_manifest_media_audit(manifest),
            options={
                "media_hash_profile": profile,
                "keywords": args.keyword,
                "limit": args.limit,
                "output": str(output),
                "input_kind": args.input_kind,
                "rules": args.rules,
            },
            input_root=input_root,
            output_files=[("docs-json", output)],
        )
        print(f"Saved docs search JSON: {output}")
        print(f"Saved audit JSON: {audit_output}")
        print(f"Candidates: {payload['summary']['candidate_count']}  Matches: {payload['summary']['match_count']}")
        return 0



def handle_manifest(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        root = resolved_path(args.root)
        input_root = resolve_input_root(root, kind=getattr(args, "input_kind", None))
        output = resolved_path(args.output)
        profile = args.media_hash_profile or "evidence"
        payload = build_manifest(input_root, [], media_hash_profile=profile)
        audit_output = checked_audit_path(parser, output, root)
        write_result(payload, output)
        write_audit_record(
            audit_output,
            command="manifest",
            media_hash_files=_manifest_media_audit(payload),
            options={"keywords": [], "output": str(output), "input_kind": args.input_kind, "media_hash_profile": profile},
            input_root=input_root,
            output_files=[("manifest-json", output)],
        )
        print(f"Saved manifest JSON: {output}")
        print(f"Saved audit JSON: {audit_output}")
        return 0



def handle_files(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        root = resolved_path(args.root)
        input_root = resolve_input_root(root, kind=getattr(args, "input_kind", None))
        output = resolved_path(args.output)
        try:
            payload = run_files_scan(
                root,
                input_kind=args.input_kind,
                categories=args.category,
                name_contains=args.name_contains,
                path_contains=args.path_contains,
                extensions=args.ext,
                modified_after=args.modified_after,
                modified_before=args.modified_before,
                limit=args.limit,
                rule_set=rule_set,
                known_good_hash_feeds=args.known_good_hash_feed,
                hide_known_good=args.hide_known_good,
                known_good_max_hash_bytes=args.known_good_max_hash_bytes,
            )
        except FileScanError as exc:
            parser.error(str(exc))
        audit_output = checked_audit_path(parser, output, root)
        write_result(payload, output)
        write_audit_record(
            audit_output,
            command="files",
            options={
                "categories": args.category or [],
                "name_contains": args.name_contains or [],
                "path_contains": args.path_contains or [],
                "extensions": args.ext or [],
                "modified_after": args.modified_after,
                "modified_before": args.modified_before,
                "limit": args.limit,
                "known_good_hash_feeds": args.known_good_hash_feed,
                "hide_known_good": args.hide_known_good,
                "known_good_max_hash_bytes": args.known_good_max_hash_bytes,
                "output": str(output),
                "input_kind": args.input_kind,
                "rules": args.rules,
            },
            input_root=input_root,
            output_files=[("files-json", output)],
        )
        print(f"Saved file scan JSON: {output}")
        print(f"Saved audit JSON: {audit_output}")
        print(f"Scanned: {payload['summary']['scanned_file_count']}  Candidates: {payload['summary']['candidate_count']}")
        return 0



def _extract_paths(payload, input_json: Path, output_dir: Path):
    yield input_json
    for entry in payload["entries"]:
        yield Path(entry["original_path"])
        yield Path(entry["extracted_path"])
    root = resolve_input_root(payload["root"]) if payload["root"] else None
    for entry in payload["skipped"]:
        source = Path(entry["original_path"])
        if member := split_member_path(source):
            yield member[0]
            continue
        yield source
        if entry["reason"] != "destination-outside-output-dir":
            yield output_dir / build_destination_relative_path(source, root)


def handle_extract(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        input_json = resolved_path(args.input_json)
        output_dir = resolved_path(args.output_dir)
        manifest_output = (
            resolved_path(args.manifest)
            if args.manifest
            else output_dir / DEFAULT_EXTRACT_MANIFEST_NAME
        )
        audit_output = audit_path_for(manifest_output)
        try:
            payload = run_extract(
                input_json,
                output_dir,
                name_contains=args.name_contains,
                path_contains=args.path_contains,
                extensions=args.ext,
                categories=args.category,
                kinds=args.kind,
                limit=args.limit,
                dry_run=args.dry_run,
                read_only=args.read_only,
                max_extract_size_bytes=args.max_extract_size_bytes,
                max_file_count=args.max_file_count,
                overwrite=args.overwrite,
                report_paths=(manifest_output, audit_output),
            )
        except ExtractError as exc:
            parser.error(str(exc))
        check_output_paths(parser, (manifest_output, audit_output), _extract_paths(payload, input_json, output_dir))
        write_result(payload, manifest_output)
        write_audit_record(
            audit_output,
            command="extract",
            options={
                "manifest": str(manifest_output),
                "output_dir": str(output_dir),
                "name_contains": args.name_contains or [],
                "path_contains": args.path_contains or [],
                "extensions": args.ext or [],
                "categories": args.category or [],
                "kinds": args.kind or [],
                "limit": args.limit,
                "dry_run": args.dry_run,
                "read_only": args.read_only,
                "max_extract_size_bytes": args.max_extract_size_bytes,
                "max_file_count": args.max_file_count,
                "overwrite": args.overwrite,
            },
            input_root=Path(payload["root"]).resolve() if payload.get("root") else None,
            input_files=[("input-json", input_json)],
            output_files=[("extract-manifest", manifest_output)]
            + [
                (f"extracted:{entry['relative_path']}", Path(entry["extracted_path"]).resolve())
                for entry in payload.get("entries", [])
            ],
        )
        print(f"Saved extract manifest JSON: {manifest_output}")
        print(f"Saved audit JSON: {audit_output}")
        print(f"Selected: {payload['summary']['selected_count']}  Extracted: {payload['summary']['extracted_count']}")
        unread = [entry for entry in payload["skipped"] if entry["reason"] == "unreadable"]
        missing = [entry for entry in payload["skipped"] if entry["reason"] == "missing"]
        if unread or missing and not payload["entries"]:
            first = (unread or missing)[0]
            print(
                f"꺼내지 못한 파일이 {len(unread or missing):,}개 있습니다. {first['original_path']}: {first.get('detail') or '파일이 없음'}",
                file=sys.stderr,
            )
            return 1
        return 0



def handle_compare(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        compare_paths_input = [resolved_path(value) for value in args.paths]
        if len(compare_paths_input) < 2:
            parser.error("compare requires at least two files")
        output = resolved_path(args.output)
        if problem := next(filter(None, map(left_without_content, compare_paths_input)), ""):
            parser.error(problem)
        try:
            if len(compare_paths_input) == 2:
                payload = compare_paths(
                    compare_paths_input[0],
                    compare_paths_input[1],
                    left_label=args.left_label,
                    right_label=args.right_label,
                    hash_files=not args.no_hash,
                    include_text_diff=not args.no_text_diff,
                    max_text_bytes=args.max_text_bytes,
                    diff_context=args.diff_context,
                    selection_rationale=args.selection_rationale,
                    review_notes=args.review_note,
                )
            else:
                payload = compare_many_paths(
                    compare_paths_input,
                    labels=args.label,
                    hash_files=not args.no_hash,
                    include_text_diff=not args.no_text_diff,
                    max_text_bytes=args.max_text_bytes,
                    diff_context=args.diff_context,
                    selection_rationale=args.selection_rationale,
                    review_notes=args.review_note,
                )
        except CompareError as exc:
            parser.error(str(exc))
        audit_output = checked_audit_path(parser, output, *compare_paths_input)
        input_names = [str(path) for path in compare_paths_input]
        for target, protected in ((output, compare_paths_input), (audit_output, [*compare_paths_input, output])):
            if output_conflicts(target, protected):
                parser.error(f"비교 결과나 감사 기록이 입력 파일이나 다른 출력과 겹치거나 하드 링크입니다: {target}")
        write_result(payload, output)
        write_audit_record(
            audit_output,
            command="compare",
            options={
                "paths": input_names,
                "left_label": args.left_label,
                "right_label": args.right_label,
                "labels": args.label or [],
                "output": str(output),
                "hash": not args.no_hash,
                "text_diff": not args.no_text_diff,
                "max_text_bytes": args.max_text_bytes,
                "diff_context": args.diff_context,
                "selection_rationale": args.selection_rationale,
                "review_note_count": len(args.review_note or []),
            },
            input_files=[(f"input:{index}", path) for index, path in enumerate(compare_paths_input, start=1)],
            output_files=[("compare-json", output)],
            notes=[
                "Compare output is review-oriented; preserve the original files and hashes for evidentiary submission.",
                "Use vsc-compare for directory tree or Volume Shadow Copy comparisons.",
            ],
        )
        if args.json:
            print_json(payload)
        else:
            summary = payload["summary"]
            status_counts = summary.get("status_counts", {})
            status_text = ", ".join(f"{key}={value}" for key, value in status_counts.items())
            print(f"Saved compare JSON: {output}")
            print(f"Saved audit JSON: {audit_output}")
            print(f"Results: {summary['result_count']}  Status: {status_text or 'none'}")
        return 0



def handle_known_good_index(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        output = resolved_path(args.output)
        try:
            payload = build_known_good_index_payload([Path(feed) for feed in args.feed])
        except FileScanError as exc:
            parser.error(str(exc))
        write_result(payload, output)
        audit_output = audit_path_for(output)
        write_audit_record(
            audit_output,
            command="known-good-index",
            options={
                "feeds": [str(resolved_path(feed)) for feed in args.feed],
                "output": str(output),
            },
            output_files=[("known-good-index-json", output)],
            notes=[
                "Local known-good index generation does not download or update NSRL by itself.",
                "Use an organization-approved NSRL/RDS source and preserve this JSON with the validation bundle.",
            ],
        )
        if args.json:
            print_json(payload)
        else:
            summary = payload["summary"]
            print(f"Saved known-good index JSON: {output}")
            print(f"Saved audit JSON: {audit_output}")
            print(
                f"Feeds: {summary['feed_count']}  Records: {summary['record_count']}  "
                f"NSRL feeds: {summary['nsrl_rds_feed_count']}  Rejected tokens: {summary['rejected_feed_token_count']}"
            )
        return 0



def handle_email_external_parse(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        try:
            payload = run_email_external_parse(
                source_path=Path(args.source),
                output_dir=resolved_path(args.output_dir),
                preferred_tool=args.preferred_tool,
                timeout_seconds=args.timeout_seconds,
                overwrite=args.overwrite,
            )
        except (EmailExternalParserError, OSError) as exc:
            parser.error(str(exc))
        if args.json:
            print_json(payload)
        else:
            print(f"Saved email external parser JSON: {payload['outputs']['json']}")
            print(f"Saved email external parser report: {payload['outputs']['markdown']}")
            print(f"Status: {payload['status']}  Export files: {payload['summary']['export_file_count']}")
        return 1 if payload["status"] == "failed" else 0



__all__ = ["HANDLERS"]


HANDLERS = {
    "docs": handle_docs,
    "manifest": handle_manifest,
    "files": handle_files,
    "extract": handle_extract,
    "compare": handle_compare,
    "known-good-index": handle_known_good_index,
    "email-external-parse": handle_email_external_parse,
}
