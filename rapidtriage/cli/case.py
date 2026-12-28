"""Case-file, case-database, sample-case, and bundle subcommand handlers."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ..core.audit import audit_path_for, write_audit_record
from ..core.backup import BackupError, build_case_backup, restore_case_backup
from ..core.bundle import BundleError, build_submission_bundle
from ..core.case import (
    CaseBookmarkError,
    case_json_lock,
    create_or_update_case_payload,
    load_case_payload,
    save_case_payload,
)
from ..core.case_catalog import CaseCatalog, CaseCatalogError
from ..core.case_db import CaseDatabaseError, open_case_database
from ..core.case_export import (
    CaseExportError,
    check_case_export_path,
    export_case_uco_jsonld,
)
from ..core.cross_case import (
    CrossCaseError,
    correlate_case_databases,
    resolve_cross_case_output,
    write_cross_case_report,
)
from ..core.docs import write_result
from ..core.keyword_packs import KeywordPackError, resolve_keyword_packs
from ..core.moved_run import evidence_locator
from ..core.report_number_check import check_report_numbers
from ..core.report_run_record import load_run_records
from ..core.review_submission import split_earlier
from ..core.run import RunModeError
from ..core.run_summary_file import RUN_SUMMARY_NAME
from ..core.sample_case import SampleCaseError, create_sample_case, run_sample_workflow
from ..core.submission import bookmarks_here
from .helpers import (
    build_source_read_review_note,
    load_source_read_review_package,
    optional_path,
    print_json,
    resolve_reviewer_identity,
    resolved_path,
)


def _write_case_audit(args: argparse.Namespace, case_path: Path, source_path: Path | None) -> Path:
    """Audit record of one ``case`` write; returns its path."""
    audit_output = audit_path_for(case_path)
    write_audit_record(
        audit_output,
        command="case",
        options={
            "case_id": args.case_id,
            "title": args.title,
            "source": str(source_path) if source_path else None,
            "pointer": args.pointer,
            "bookmark_id": args.bookmark_id,
            "tags": args.tag or [],
            "review_status": args.review_status,
            "include_in_report": args.include_in_report,
        },
        input_files=[("source-json", source_path)] if source_path else [],
        output_files=[("case-json", case_path)],
    )
    return audit_output


def handle_case(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        case_path = resolved_path(args.case_json)
        if args.show:
            try:
                payload = load_case_payload(case_path)
            except (FileNotFoundError, CaseBookmarkError) as exc:
                parser.error(str(exc))
            print_json(payload)
            return 0

        source_path = optional_path(args.source)
        try:
            with case_json_lock(case_path):
                payload = create_or_update_case_payload(
                    case_path,
                    case_id=args.case_id,
                    title=args.title,
                    source_path=source_path,
                    source_pointer=args.pointer,
                    bookmark_id=args.bookmark_id,
                    tags=args.tag or [],
                    note=args.note,
                    review_status=args.review_status,
                    include_in_report=args.include_in_report or None,
                )
                save_case_payload(case_path, payload)
                audit_output = _write_case_audit(args, case_path, source_path)
        except (FileNotFoundError, CaseBookmarkError) as exc:
            parser.error(str(exc))
        print(f"Saved case JSON: {case_path}")
        print(f"Saved audit JSON: {audit_output}")
        print(f"Bookmarks: {payload['summary']['bookmark_count']}")
        return 0



def handle_case_backup(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        try:
            payload = build_case_backup(
                database_path=resolved_path(args.database),
                output_dir=resolved_path(args.output_dir),
                overwrite=args.overwrite,
            )
        except (BackupError, OSError) as exc:
            parser.error(str(exc))
        if args.json:
            print_json(payload)
        else:
            print(f"Saved case backup manifest: {resolved_path(args.output_dir) / 'rapidtriage-case-backup-manifest.json'}")
            print(f"Copied files: {payload['copied_count']}")
        return 0



def handle_case_restore(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        try:
            payload = restore_case_backup(
                manifest_path=resolved_path(args.manifest),
                output_path=resolved_path(args.output),
                overwrite=args.overwrite,
                force=args.force,
            )
        except (BackupError, OSError) as exc:
            parser.error(str(exc))
        if args.json:
            print_json(payload)
        else:
            print(f"Restored case database: {payload['restored_database']}")
            print(f"Hash verified: {payload['hash_verified']}")
        return 0



def handle_case_acquisition(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        database = open_case_database(resolved_path(args.database))
        try:
            if args.list:
                records = database.list_acquisition_metadata(args.case_id)
                payload = {
                    "command": "case-acquisition",
                    "database": str(database.path),
                    "case_id": args.case_id,
                    "records": records,
                    "record_count": len(records),
                }
            else:
                record = database.record_acquisition_metadata(
                    case_id=args.case_id,
                    evidence_source_citation_id=args.evidence_source_citation_id,
                    operator=args.operator,
                    acquisition_started_at=args.started_at,
                    acquisition_completed_at=args.completed_at,
                    source_identifier=args.source_identifier,
                    write_blocker=args.write_blocker,
                    acquisition_tool=args.tool,
                    acquisition_tool_version=args.tool_version,
                    whole_source_sha256=args.whole_source_sha256,
                    notes=args.notes,
                )
                payload = {
                    "command": "case-acquisition",
                    "database": str(database.path),
                    "case_id": args.case_id,
                    "record": record,
                }
        except CaseDatabaseError as exc:
            parser.error(str(exc))
        if args.json:
            print_json(payload)
        elif args.list:
            print(f"Acquisition metadata records: {payload['record_count']}")
            for record in payload["records"]:
                print(f"- {record['citation_id']} source={record['source_identifier']} operator={record['operator']}")
        else:
            record = payload["record"]
            print(f"Recorded acquisition metadata: {record['citation_id']}")
            if record.get("whole_source_sha256"):
                print(f"Whole-source SHA256: {record['whole_source_sha256']}")
        return 0



def _required_case_id(args: argparse.Namespace, parser: argparse.ArgumentParser, option: str) -> str:
    case_id = args.case_id or args.create_case
    if not case_id:
        parser.error(f"--case-id or --create-case is required with {option}")
    return case_id


def _print_case_db_summary(payload: dict[str, object]) -> None:
    print(f"Initialized case DB: {payload['database']}")
    print(f"Schema version: {payload['schema_version']}")
    created_case = payload["created_case"]
    if created_case:
        print(f"Created case: {created_case['case_id']}")
    imported_run = payload["imported_run"]
    if imported_run:
        print(f"Imported run into case: {imported_run['case_id']}")
        print(f"Import counts: {imported_run['summary']}")
    imported_vsc_compare = payload["imported_vsc_compare"]
    if imported_vsc_compare:
        print(f"Imported VSC compare into case: {imported_vsc_compare['case_id']}")
        print(f"VSC import counts: {imported_vsc_compare['summary']}")
    imported_worker_jsonl = payload["imported_worker_jsonl"]
    if imported_worker_jsonl:
        print(f"Imported worker JSONL into case: {imported_worker_jsonl['case_id']}")
        print(f"Worker import counts: {imported_worker_jsonl['summary']}")
    search_index_health = payload["search_index_health"]
    if search_index_health:
        print(
            "Search index health: "
            f"{search_index_health['status']} "
            f"(missing={search_index_health['summary']['missing_index_rows']}, "
            f"orphan={search_index_health['summary']['orphan_fts_rows']})"
        )
    rebuilt_search_indexes = payload["rebuilt_search_indexes"]
    if rebuilt_search_indexes:
        print(f"Rebuilt search indexes: {rebuilt_search_indexes['status']}")
    cases = payload["cases"]
    if cases:
        print(f"Cases: {len(cases)}")
        for case in cases:
            print(f"- {case['case_id']}: {case['name']}")


def handle_case_db(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        database_path = resolved_path(args.database)
        try:
            database = open_case_database(database_path)
            init_payload = database.initialize()
            created_case = None
            imported_run = None
            imported_vsc_compare = None
            imported_worker_jsonl = None
            search_index_health = None
            rebuilt_search_indexes = None
            if args.create_case:
                created_case = database.create_case(
                    case_id=args.create_case,
                    name=args.name,
                    description=args.description,
                    examiner=args.examiner,
                    organization=args.organization,
                    case_root=optional_path(args.case_root),
                )
                database.add_audit_event(
                    case_id=created_case.case_id,
                    action="case.created",
                    target_type="case",
                    target_id=created_case.case_id,
                    params_json=json.dumps({"command": "case-db"}, ensure_ascii=False),
                )
            if args.import_run:
                import_case_id = _required_case_id(args, parser, "--import-run")
                imported_run = database.import_run_output(
                    resolved_path(args.import_run),
                    case_id=import_case_id,
                    case_name=args.name,
                )
            if args.import_vsc_compare:
                import_case_id = _required_case_id(args, parser, "--import-vsc-compare")
                imported_vsc_compare = database.import_vsc_compare(
                    resolved_path(args.import_vsc_compare),
                    case_id=import_case_id,
                    case_name=args.name,
                )
            if args.import_worker_jsonl:
                import_case_id = _required_case_id(args, parser, "--import-worker-jsonl")
                imported_worker_jsonl = database.import_worker_jsonl(
                    resolved_path(args.import_worker_jsonl),
                    case_id=import_case_id,
                    case_name=args.name,
                )
            if args.search_index_health:
                health_case_id = _required_case_id(args, parser, "--search-index-health")
                search_index_health = database.search_index_health(health_case_id)
            if args.rebuild_search_indexes:
                rebuild_case_id = _required_case_id(args, parser, "--rebuild-search-indexes")
                rebuilt_search_indexes = database.rebuild_search_indexes(rebuild_case_id)
                search_index_health = rebuilt_search_indexes["after"]
            cases = database.list_cases() if args.list or created_case is not None else []
        except CaseDatabaseError as exc:
            parser.error(str(exc))
        payload = {
            "command": "case-db",
            "database": str(database_path),
            "schema_version": init_payload["schema_version"],
            "tables": init_payload["tables"],
            "created_case": created_case.to_dict() if created_case else None,
            "imported_run": imported_run,
            "imported_vsc_compare": imported_vsc_compare,
            "imported_worker_jsonl": imported_worker_jsonl,
            "search_index_health": search_index_health,
            "rebuilt_search_indexes": rebuilt_search_indexes,
            "cases": [case.to_dict() for case in cases],
        }
        if args.json:
            print_json(payload)
        else:
            _print_case_db_summary(payload)
        return 0



def handle_case_search(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        database_path = resolved_path(args.database)
        output = optional_path(args.output)
        try:
            if output:
                check_case_export_path(database_path, output)
            resolved_keywords = resolve_keyword_packs(
                args.keyword,
                pack_names=args.keyword_pack,
                pack_files=[Path(path) for path in (args.keyword_pack_file or [])],
            )
        except (KeywordPackError, CaseExportError, OSError) as exc:
            parser.error(str(exc))
        try:
            database = open_case_database(database_path)
            payload = database.search_case(
                case_id=args.case_id,
                keywords=resolved_keywords,
                limit=args.limit,
                cursor=args.cursor,
                sources=args.source,
                metadata_filters=args.metadata,
                review_status=args.review_status,
                verification_status=args.verification_status,
            )
            if args.save_as:
                payload["saved_search"] = database.save_search(
                    case_id=args.case_id,
                    name=args.save_as,
                    keywords=resolved_keywords,
                    limit=args.limit,
                    sources=args.source,
                    metadata_filters=args.metadata,
                    review_status=args.review_status,
                    verification_status=args.verification_status,
                    created_by="cli",
                )
        except CaseDatabaseError as exc:
            parser.error(str(exc))
        if output:
            write_result(payload, output)
        if args.json or output:
            print_json(payload)
        else:
            print(f"Case search matches: {payload['summary']['match_count']}")
            for warning in payload["warnings"]:
                print(f"주의: {warning}")
            if left_out := payload["summary"]["same_row_in_later_import_count"]:
                print(f"참고: 같은 증거를 다시 가져와 내용이 똑같은 앞선 행 {left_out:,}개는 검색에서 한 번만 보여 줍니다")
            for match in payload["matches"]:
                print(
                    f"- {match['citation_id']} [{match['source']}] "
                    f"{match.get('title') or match.get('path')}: {match.get('preview') or ''}"
                )
        return 0



def handle_case_review(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        try:
            database = open_case_database(resolved_path(args.database))
            review_note_parts = [args.note.strip()] if args.note else []
            source_citation_package = None
            if args.source_read_json:
                source_citation_package = load_source_read_review_package(resolved_path(args.source_read_json))
                review_note_parts.append(build_source_read_review_note(source_citation_package))
            payload = database.mark_review(
                case_id=args.case_id,
                target_type=args.target_type,
                target_id=args.target_id,
                status=args.status,
                verification_status=args.verification_status,
                tags=args.tag,
                note="\n\n".join(review_note_parts) if review_note_parts else None,
                reviewer=resolve_reviewer_identity(args.reviewer),
                assignee=args.assignee,
                priority=args.priority,
                due_at=args.due_at,
                include_in_report=args.include_in_report,
                source_citation_package=source_citation_package,
            )
        except (CaseDatabaseError, ValueError) as exc:
            parser.error(str(exc))
        if args.json:
            print_json(payload)
        else:
            print(f"Saved review mark: {payload['citation_id']}")
            print(f"Target: {payload['target_type']}:{payload['target_id']}")
            print(f"Status: {payload['status']} / {payload['verification_status']}")
        return 0



def handle_case_db_report(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        try:
            database_path = resolved_path(args.database)
            output = optional_path(args.output)
            if output:
                check_case_export_path(database_path, output)
            database = open_case_database(database_path)
            payload = database.export_reviewed_items(
                case_id=args.case_id,
                include_all=args.include_all,
                max_items=args.max_items,
            )
        except (CaseDatabaseError, CaseExportError, OSError) as exc:
            parser.error(str(exc))
        if output:
            write_result(payload, output)
        if args.json or args.output:
            print_json(payload)
        else:
            print(f"Case DB report candidates: {payload['summary']['exported_item_count']}")
            summary = payload["summary"]
            if summary["omitted_item_count"]:
                print(f"선택 {summary['selected_item_count']:,}건 중 최대 항목 수 제한으로 {summary['omitted_item_count']:,}건 생략")
            changed = payload["audit_integrity"]["summary"]["recorded_head_mismatch_count"]
            if changed:
                print(f"경고: 감사 기록이 이전에 저장한 해시 {changed}개와 다릅니다. 그 뒤에 감사 기록이 바뀌었습니다.")
            for item in payload["items"]:
                print(
                    f"- {item['review_citation_id']} -> {item['target_citation_id']} "
                    f"[{item['source']}] {item.get('title') or item.get('path')}"
                )
        return 0



def handle_case_export_uco(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
    database_path = resolved_path(args.database)
    if not database_path.is_file():
        parser.error(f"case database not found: {database_path}")
    output = optional_path(args.output)
    try:
        if output:
            check_case_export_path(database_path, output)
        database = open_case_database(database_path)
        payload = export_case_uco_jsonld(
            database,
            case_id=args.case_id,
            output=output,
            max_rows=args.max_rows,
        )
    except (CaseDatabaseError, CaseExportError, OSError) as exc:
        parser.error(str(exc))
    if args.json:
        print_json(payload)
    else:
        summary = payload["summary"]
        print(f"Saved CASE/UCO JSON-LD export: {payload['output']}")
        print(f"Graph nodes: {sum(int(value) for value in summary.get('node_counts', {}).values())}")
        if summary.get("truncated"):
            print(f"Truncated tables: {', '.join(summary.get('truncated_tables', []))}")
    return 0



def handle_cross_case_correlate(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
    try:
        databases = [Path(path) for path in args.databases]
        output = resolve_cross_case_output(databases, Path(args.output) if args.output else None)
        for database in databases:
            check_case_export_path(database, output)
        payload = correlate_case_databases(
            databases,
            case_ids=args.case_id or [],
            max_shared=args.max_shared,
        )
        output_path = write_cross_case_report(payload, output)
    except (CrossCaseError, CaseExportError, OSError) as exc:
        parser.error(str(exc))
    payload["output"] = str(output_path)
    if args.json:
        print_json(payload)
    else:
        summary = payload["summary"]
        print(f"Saved cross-case correlation report: {output_path}")
        print(f"Correlated scopes: {summary['scope_count']}")
        print(
            "Shared: "
            f"{summary['shared_hash_count']} hashes, "
            f"{summary['shared_path_count']} paths, "
            f"{summary['shared_artifact_identifier_count']} artifact identifiers"
        )
        print(f"Correlated scope pairs: {summary['correlated_scope_pair_count']}")
        counts, coverage = summary["shared_contact_counts"], payload["shared_contacts_coverage"]
        print(f"같은 값: 전화번호 {counts['phone']}건, 메일 주소 {counts['mail']}건, 우편 주소 {counts['address']}건")
        if summary["shared_contacts_truncated"]:
            print(f"전체 {coverage['shared_value_total']}건 가운데 앞의 {summary['shared_contact_count']}건만 적었습니다.")
        print(coverage["note"])
        masked = sum(scope["masked_value_count"] for scope in coverage["scopes"])
        if masked:
            print(f"가려서 저장된 값은 비교하지 않습니다: {masked:,}개")
        for scope in coverage["scopes"]:
            if scope["note"]:
                print(f"{scope['scope']}: {scope['note']}")
    return 0



def handle_case_catalog(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        catalog = CaseCatalog(resolved_path(args.catalog))
        added_case = None
        exported = None
        imported = None
        try:
            if args.add_run:
                if not args.case_id:
                    parser.error("--case-id is required with --add-run")
                added_case = catalog.add_run(
                    run_output=resolved_path(args.add_run),
                    case_id=args.case_id,
                    name=args.name,
                    description=args.description,
                    examiner=args.examiner,
                    organization=args.organization,
                )
            if args.export:
                archive = resolved_path(args.archive) if args.archive else Path(f"{args.export}.zip").resolve()
                exported = catalog.export_case(case_id=args.export, output_zip=archive)
            if args.import_archive:
                imported = catalog.import_archive(resolved_path(args.import_archive))
            cases = catalog.list_cases() if args.list or not any([added_case, exported, imported]) else []
        except CaseCatalogError as exc:
            parser.error(str(exc))
        payload = {
            "command": "case-catalog",
            "catalog": str(catalog.path),
            "added_case": added_case,
            "exported": exported,
            "imported": imported,
            "cases": cases,
        }
        if args.json:
            print_json(payload)
        else:
            if added_case:
                print(f"Added case: {added_case['case_id']}")
            if exported:
                print(f"Exported case archive: {exported['archive']}")
                for missing in exported["missing_run_summaries"]:
                    print(f"주의: 처리 작업 요약을 찾지 못해 넣지 않았습니다: {missing}")
            if imported:
                print(f"Imported case: {imported['case_id']}")
            if cases:
                print(f"Cases: {len(cases)}")
                for case in cases:
                    print(f"- {case.get('case_id')}: {case.get('name')} ({len(case.get('runs', []))} runs)")
        return 0



def handle_sample(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        output_dir = resolved_path(args.output_dir)
        try:
            payload = (
                run_sample_workflow(output_dir, mode=args.mode, overwrite=args.overwrite, read_only=args.read_only)
                if args.run
                else create_sample_case(output_dir, overwrite=args.overwrite)
            )
        except (SampleCaseError, RunModeError, OSError) as exc:
            parser.error(str(exc))
        if args.json:
            print_json(payload)
        else:
            print(f"예제 증거 폴더: {payload['evidence_root']}")
            print(f"예상 결과 안내: {payload['expected']}")
            if payload.get("run"):
                run_payload = payload["run"]
                print(f"예제 실행 요약(JSON): {run_payload['summary']}")
                print(f"예제 실행 보고서: {run_payload['report']}")
                print(f"실습 목록: {run_payload['training_lab_manifest']}")
        return 0



def handle_bundle(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        beside = resolved_path(args.case_json).with_name(RUN_SUMMARY_NAME)
        summary_path = resolved_path(args.run_summary) if args.run_summary else beside if beside.is_file() else None
        try:
            run_summary, run_audit = load_run_records(summary_path) if summary_path else (None, None)
            payload = build_submission_bundle(
                case_json=resolved_path(args.case_json),
                output_dir=resolved_path(args.output_dir),
                allowed_roots=[resolved_path(path) for path in args.allowed_root],
                include_all=args.include_all,
                max_items=args.max_items,
                title=args.title,
                run_summary=run_summary,
                run_audit=run_audit,
            )
        except (BundleError, CaseBookmarkError, OSError, ValueError) as exc:
            parser.error(str(exc))
        if args.json:
            print_json(payload)
        else:
            print(f"제출 해시 목록: {payload['outputs']['manifest']}")
            print(f"번들 ZIP: {payload['outputs']['archive']}")
            print(f"번들 ZIP SHA-256: {payload['archive_hashes']['sha256']}")
            if summary_path is None:
                print(
                    f"실행 요약({RUN_SUMMARY_NAME})을 찾지 못해 보고서의 도구 버전·원본 해시·처리 한계를 '알 수 없음'으로 적었습니다. "
                    "--run-summary로 지정하고 다시 만드십시오."
                )
        return 0


REPORT_NUMBER_VERDICTS = {"passed": "기록과 일치", "failed": "기록과 다름", "incomplete": "일부 확인 못 함"}


REPORT_NUMBER_PROBLEMS = {
    "no-record": "대조할 기록({record})을 지정하지 않음",
    "unreadable": "숫자로 읽을 수 없는 값({reported})이라 대조하지 못함",
    "no-citation": "인용 번호가 없어 어느 항목의 크기({reported})인지 확인하지 못함",
    "no-item": "기록에 이 항목의 크기가 없어 대조하지 못함",
}


def handle_report_numbers(args: argparse.Namespace, parser: argparse.ArgumentParser, rule_set) -> int:
        """Exit 1 when a bound line differs from its record, 2 (argparse) when a file cannot be read."""
        try:
            markdown = Path(args.report).expanduser().read_text(encoding="utf-8")
            records = {
                name: json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
                for name, path in (("case", args.case), ("manifest", args.manifest), ("run_summary", args.run_summary))
                if path
            }
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        if isinstance(records.get("case"), dict) and isinstance(records["case"].get("bookmarks"), list):
            # WHY: evidence: a report counts only the decisions on the present results.
            records["case"] = split_earlier(bookmarks_here(records["case"], evidence_locator(records.get("run_summary") or {})))
        result = check_report_numbers(markdown, records)
        if args.json:
            print_json(result)
        else:
            bound = result["bound"]
            print(
                f"결과: {REPORT_NUMBER_VERDICTS[result['verdict']]} (기록과 대조한 줄 {len(bound)}개, "
                f"사용한 기록: {', '.join(result['records']) or '없음'})"
            )
            for item in bound:
                if item["status"] == "mismatch":
                    print(
                        f"  ! {item['line']}행 {item['label']}: 보고서 {item['reported']}, "
                        f"기록 {item['expected']} ({item['record']})"
                    )
                elif item["status"] != "match":
                    print(f"  ! {item['line']}행 {item['label']}: {REPORT_NUMBER_PROBLEMS[item['status']].format_map(item)}")
            typed = [item for item in result["free"] if item["status"] == "typed"]
            print(f"어느 기록에도 없는 숫자: {len(typed)}개 (하나씩 직접 확인해야 함)")
            for item in typed:
                print(f"  {item['line']}행: {item['number']}  | {item['text']}")
        return 1 if result["verdict"] == "failed" else 0



__all__ = ["HANDLERS"]


HANDLERS = {
    "case": handle_case,
    "case-backup": handle_case_backup,
    "case-restore": handle_case_restore,
    "case-acquisition": handle_case_acquisition,
    "case-db": handle_case_db,
    "case-search": handle_case_search,
    "case-review": handle_case_review,
    "case-db-report": handle_case_db_report,
    "case-export-uco": handle_case_export_uco,
    "cross-case-correlate": handle_cross_case_correlate,
    "case-catalog": handle_case_catalog,
    "sample": handle_sample,
    "bundle": handle_bundle,
    "report-numbers": handle_report_numbers,
}
