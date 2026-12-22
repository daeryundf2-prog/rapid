"""Parser fixture corpus manifest, report-grade plan and trusted diff."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..audit import compute_sha256
from ..forensic_accuracy import build_accuracy_gate
from .constants import (
    FIXTURE_CORPUS_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    FIXTURE_CORPUS_TRUSTED_DIFF_BLOCKER_82,
    PARSER_FIXTURE_CORPUS_GAP_ID,
    VALIDATION_TRUSTED_TOOLS,
    hashlib_json,
)
from .manifest_diff import (
    compare_indexed_manifests,
    missing_validation_trusted_diff,
    validation_trusted_diff_result,
)

PARSER_FIXTURE_AREAS: tuple[dict[str, object], ...] = (
    {
        "id": "windows-eventlog",
        "parser": "Windows EVTX/EventLog",
        "fixture_globs": ("tests/fixtures/rapidtriage/windows_artifacts/Windows/System32/winevt/Logs/*",),
        "test_files": ("tests/test_rapidtriage_windows_artifacts_collectors.py",),
        "expected_edge_cases": ("XML import", "native EVTX candidate rows", "deleted/corrupt candidate cautions"),
    },
    {
        "id": "windows-registry",
        "parser": "Windows Registry/NTUSER/SAM/SYSTEM",
        "fixture_globs": ("tests/fixtures/rapidtriage/windows_artifacts/**/*.reg",),
        "test_files": ("tests/test_rapidtriage_windows_artifacts_collectors.py", "tests/windows_artifact_fixtures.py"),
        "expected_edge_cases": ("native hive inventory", "deleted cell candidates", "user hive activity pivots"),
    },
    {
        "id": "windows-execution",
        "parser": "Prefetch/Amcache/ShimCache/BAM execution",
        "fixture_globs": ("tests/fixtures/rapidtriage/windows_artifacts/Windows/Prefetch/*",),
        "test_files": ("tests/test_rapidtriage_windows_artifacts_collectors.py",),
        "expected_edge_cases": ("Prefetch version hints", "execution registry exports", "PowerShell history"),
    },
    {
        "id": "browser",
        "parser": "Browser history/storage",
        "fixture_globs": ("tests/fixtures/rapidtriage/windows_artifacts/**/History", "tests/fixtures/rapidtriage/windows_artifacts/**/places.sqlite"),
        "test_files": ("tests/test_rapidtriage_windows_artifacts.py", "tests/test_rapidtriage_api.py"),
        "expected_edge_cases": ("Chrome/Edge/Firefox history", "download Zone.Identifier", "AI prompt candidates"),
    },
    {
        "id": "mobile-export",
        "parser": "Mobile vendor/export import",
        "fixture_globs": (),
        "test_files": ("tests/test_rapidtriage_mobile_export.py",),
        "expected_edge_cases": ("messages", "contacts/calls", "protected keychain inventory"),
    },
    {
        "id": "cloud-export",
        "parser": "Cloud export/API import",
        "fixture_globs": (),
        "test_files": ("tests/test_rapidtriage_cloud_export.py", "tests/test_rapidtriage_cloud_collect.py"),
        "expected_edge_cases": ("authorized JSON exports", "credential redaction", "API response hashing"),
    },
    {
        "id": "email",
        "parser": "Email EML/MBOX/PST/OST inventory",
        "fixture_globs": (),
        "test_files": ("tests/test_rapidtriage_email_artifacts.py",),
        "expected_edge_cases": ("EML", "MBOX", "PST/OST candidate inventory"),
    },
    {
        "id": "memory",
        "parser": "Memory/Volatility import",
        "fixture_globs": (),
        "test_files": ("tests/test_rapidtriage_memory_volatility.py",),
        "expected_edge_cases": ("Volatility JSON", "BitLocker key checksum validation", "bounded dump string pivots"),
    },
    {
        "id": "media-ocr",
        "parser": "Media/OCR review",
        "fixture_globs": (),
        "test_files": ("tests/test_rapidtriage_media_image.py",),
        "expected_edge_cases": ("image hash", "similarity bucket", "OCR sidecar"),
    },
)


def build_parser_fixture_corpus(
    fixture_root: Path,
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    fixture_root = fixture_root.expanduser().resolve()
    rows: list[dict[str, object]] = []
    for area in PARSER_FIXTURE_AREAS:
        fixture_paths: list[str] = []
        for pattern in area["fixture_globs"]:
            fixture_paths.extend(str(path.relative_to(fixture_root)) for path in sorted(fixture_root.glob(str(pattern))) if path.exists())
        test_files = [str(path) for path in area["test_files"] if (fixture_root / str(path)).exists()]
        fixture_file_manifest = fixture_corpus_file_manifest(fixture_root, fixture_paths)
        test_file_manifest = fixture_corpus_file_manifest(fixture_root, test_files)
        area_core = {
            "id": area["id"],
            "fixture_hashes": [str(row.get("sha256") or "") for row in fixture_file_manifest if row.get("sha256")],
            "test_hashes": [str(row.get("sha256") or "") for row in test_file_manifest if row.get("sha256")],
            "expected_edge_cases": list(area["expected_edge_cases"]),
        }
        release_gate_row = {
            "area_id": area["id"],
            "parser": area["parser"],
            "fixture_count": len(fixture_paths),
            "test_file_count": len(test_files),
            "fixture_hash_count": len(area_core["fixture_hashes"]),
            "test_file_hash_count": len(area_core["test_hashes"]),
            "expected_edge_case_count": len(area["expected_edge_cases"]),
            "fixture_backed": bool(fixture_paths or test_files),
        }
        rows.append(
            {
                "id": area["id"],
                "parser": area["parser"],
                "fixture_count": len(fixture_paths),
                "fixture_paths": fixture_paths[:25],
                "fixture_file_manifest": fixture_file_manifest[:25],
                "fixture_hash_count": len(area_core["fixture_hashes"]),
                "test_files": test_files,
                "test_file_count": len(test_files),
                "test_file_manifest": test_file_manifest,
                "test_file_hash_count": len(area_core["test_hashes"]),
                "expected_edge_cases": list(area["expected_edge_cases"]),
                "fixture_backed": bool(fixture_paths or test_files),
                "area_manifest_hash": hashlib_json(area_core),
                "release_gate_row": release_gate_row,
                "release_gate_row_hash": hashlib_json(release_gate_row),
                "commercial_gap_ids": [PARSER_FIXTURE_CORPUS_GAP_ID],
                "release_gate": "add at least one fixture/test before changing parser output semantics",
            }
        )
    covered = sum(1 for row in rows if row["fixture_backed"])
    fixture_digest = fixture_corpus_digest(rows)
    release_gate_matrix = fixture_release_gate_matrix(rows)
    satisfied = [
        "parser areas inventoried",
        "fixture/test counts recorded",
        "fixture/test file hashes recorded",
        "fixture corpus digest emitted",
        "expected edge cases listed",
        "coverage status summarized",
        "release gate for parser changes recorded",
        "fixture release gate matrix hash emitted",
    ]
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted fixture corpus manifest diff pass")
    report_grade_validation_plan = build_fixture_corpus_report_grade_validation_plan(
        fixture_root=fixture_root,
        areas=rows,
        fixture_digest=fixture_digest,
        release_gate_matrix=release_gate_matrix,
        trusted_diff=trusted_diff,
    )
    satisfied.append("fixture corpus report-grade validation plan emitted")
    satisfied.append("fixture corpus report-grade ready slots emitted")
    return {
        "fixture_root": str(fixture_root),
        "parser_area_count": len(rows),
        "fixture_backed_count": covered,
        "coverage_status": "fixture-backed-baseline" if covered == len(rows) else "fixture-gaps-present",
        "fixture_corpus_digest": fixture_digest,
        "fixture_release_gate_matrix": release_gate_matrix,
        "fixture_release_gate_matrix_hash": release_gate_matrix["matrix_hash"],
        "fixture_corpus_report_grade_validation_plan": report_grade_validation_plan,
        "fixture_corpus_report_grade_validation_plan_hash": report_grade_validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
        "commercial_gap_ids": [PARSER_FIXTURE_CORPUS_GAP_ID],
        "ready_for_court_report": covered == len(rows),
        "trusted_fixture_corpus_diff": dict(trusted_diff) if trusted_diff else missing_validation_trusted_diff(
            PARSER_FIXTURE_CORPUS_GAP_ID,
            FIXTURE_CORPUS_TRUSTED_DIFF_BLOCKER_82,
            trusted_tool="fixture-corpus-manifest",
        ),
        "blockers": list(report_grade_validation_plan["blockers"]),
        "core_accuracy_gates": [
            build_accuracy_gate(
                82,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"parser_area_count:{len(rows)}",
                    f"fixture_backed_count:{covered}",
                    f"fixture_root:{fixture_root}",
                    f"fixture_corpus_digest:{fixture_digest}",
                    f"fixture_release_gate_matrix_hash:{release_gate_matrix['matrix_hash']}",
                    f"fixture_corpus_report_grade_validation_plan_hash:{report_grade_validation_plan['validation_plan_hash']}",
                    f"report_grade_ready_slot_count:{report_grade_validation_plan['ready_slot_count']}",
                    f"report_grade_blocking_slot_count:{report_grade_validation_plan['blocking_slot_count']}",
                ],
            )
        ],
        "areas": rows,
    }


def build_fixture_corpus_report_grade_validation_plan(
    *,
    fixture_root: Path,
    areas: Sequence[Mapping[str, object]],
    fixture_digest: str,
    release_gate_matrix: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    fixture_file_hash_count = sum(int(row.get("fixture_hash_count") or 0) for row in areas)
    test_file_hash_count = sum(int(row.get("test_file_hash_count") or 0) for row in areas)
    expected_edge_case_count = sum(len(row.get("expected_edge_cases") or []) for row in areas)
    fixture_backed_count = sum(1 for row in areas if row.get("fixture_backed"))
    area_manifest_hashes = [str(row.get("area_manifest_hash") or "") for row in areas if row.get("area_manifest_hash")]
    file_hash_rows = []
    for row in areas:
        for key in ("fixture_file_manifest", "test_file_manifest"):
            for file_row in row.get(key) or []:
                if not isinstance(file_row, Mapping):
                    continue
                file_hash_rows.append(
                    {
                        "area_id": str(row.get("id") or ""),
                        "kind": "fixture" if key == "fixture_file_manifest" else "test",
                        "path": str(file_row.get("path") or ""),
                        "exists": bool(file_row.get("exists")),
                        "sha256": str(file_row.get("sha256") or ""),
                        "size_bytes": file_row.get("size_bytes"),
                    }
                )
    ready_slots: list[dict[str, object]] = [
        {
            "slot_id": "fixture-corpus-digest",
            "status": "ready",
            "evidence_ref": "parser_fixture_corpus.fixture_corpus_digest",
            "evidence_hash": fixture_digest,
            "description": "Fixture corpus digest binds parser areas, fixture/test counts, and area manifest hashes.",
        },
        {
            "slot_id": "fixture-release-gate-matrix",
            "status": "ready",
            "evidence_ref": "parser_fixture_corpus.fixture_release_gate_matrix_hash",
            "evidence_hash": str(release_gate_matrix.get("matrix_hash") or ""),
            "description": "Release gate matrix records whether parser changes have fixture/test coverage.",
        },
        {
            "slot_id": "area-manifest-hashes",
            "status": "ready",
            "evidence_ref": "parser_fixture_corpus.areas[].area_manifest_hash",
            "evidence_hash": hashlib_json({"area_manifest_hashes": area_manifest_hashes}),
            "description": "Per-area hashes make fixture and test coverage rows individually citable.",
        },
        {
            "slot_id": "fixture-and-test-file-hashes",
            "status": "ready",
            "evidence_ref": "parser_fixture_corpus.areas[].fixture_file_manifest/test_file_manifest",
            "evidence_hash": hashlib_json({"file_hash_rows": file_hash_rows}),
            "description": "Fixture and regression-test files are represented by path, existence, size, and SHA256 rows.",
        },
        {
            "slot_id": "expected-edge-case-matrix",
            "status": "ready",
            "evidence_ref": "parser_fixture_corpus.areas[].expected_edge_cases",
            "evidence_hash": hashlib_json(
                {
                    "edge_cases": [
                        {
                            "area_id": str(row.get("id") or ""),
                            "expected_edge_cases": [str(value) for value in row.get("expected_edge_cases") or []],
                        }
                        for row in areas
                    ]
                }
            ),
            "description": "Expected edge cases describe what each parser fixture family must protect.",
        },
        {
            "slot_id": "coverage-status",
            "status": "ready",
            "evidence_ref": "parser_fixture_corpus.coverage_status",
            "evidence_hash": hashlib_json(
                {
                    "parser_area_count": len(areas),
                    "fixture_backed_count": fixture_backed_count,
                    "fixture_file_hash_count": fixture_file_hash_count,
                    "test_file_hash_count": test_file_hash_count,
                }
            ),
            "description": "Coverage status summarizes fixture-backed parser areas and file-hash coverage.",
        },
    ]
    blocking_slots: list[dict[str, object]] = [
        {
            "slot_id": "trusted-fixture-corpus-manifest-diff",
            "status": "blocked",
            "blocker": FIXTURE_CORPUS_TRUSTED_DIFF_BLOCKER_82
            if not trusted_diff or trusted_diff.get("status") != "pass"
            else "trusted-fixture-diff-present-but-commercial-retest-required",
            "required_evidence": "trusted fixture corpus manifest diff covering area hashes, release-gate rows, and fixture/test file hashes",
        },
        {
            "slot_id": "malformed-deleted-native-versioned-fixtures",
            "status": "blocked",
            "blocker": "malformed-deleted-native-versioned-fixture-corpus-required",
            "required_evidence": "malformed, deleted, native binary, and versioned fixture corpus for each report-grade parser family",
        },
        {
            "slot_id": "parser-version-compatibility-matrix",
            "status": "blocked",
            "blocker": "parser-version-fixture-matrix-required",
            "required_evidence": "parser-version and app/OS-version matrix showing which fixture set validates each supported format",
        },
        {
            "slot_id": "release-blocking-fixture-policy",
            "status": "blocked",
            "blocker": "release-blocking-fixture-policy-required",
            "required_evidence": "CI/release policy proving parser semantic changes fail without matching fixture/test updates",
        },
        {
            "slot_id": "coverage-threshold-signoff",
            "status": "blocked",
            "blocker": "fixture-coverage-threshold-signoff-required",
            "required_evidence": "forensic lead signoff for minimum fixture coverage and accepted unsupported structures",
        },
        {
            "slot_id": "broad-platform-fixture-corpus",
            "status": "blocked",
            "blocker": "broad-platform-fixture-corpus-required",
            "required_evidence": "Windows, macOS, Linux, mobile, cloud, email, media, memory, and OCR corpus coverage for report-grade claims",
        },
    ]
    plan_core = {
        "profile_version": FIXTURE_CORPUS_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 82,
        "gap_id": PARSER_FIXTURE_CORPUS_GAP_ID,
        "commercial_gap_ids": [PARSER_FIXTURE_CORPUS_GAP_ID],
        "fixture_root": str(fixture_root),
        "fixture_root_hash": hashlib.sha256(str(fixture_root).encode("utf-8", errors="replace")).hexdigest(),
        "parser_area_count": len(areas),
        "fixture_backed_count": fixture_backed_count,
        "fixture_file_hash_count": fixture_file_hash_count,
        "test_file_hash_count": test_file_hash_count,
        "expected_edge_case_count": expected_edge_case_count,
        "fixture_corpus_digest": fixture_digest,
        "fixture_release_gate_matrix_hash": str(release_gate_matrix.get("matrix_hash") or ""),
        "trusted_diff_status": str((trusted_diff or {}).get("status") or "missing"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": [str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")],
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": "Use as internal #82 fixture-corpus control evidence only; do not claim report-grade parser validation until blocking slots are satisfied.",
    }
    return {**plan_core, "validation_plan_hash": hashlib_json(plan_core)}


def fixture_corpus_file_manifest(root: Path, relative_paths: Sequence[str]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for relative_path in relative_paths:
        path = (root / relative_path).resolve()
        exists = path.exists()
        rows.append(
            {
                "path": relative_path,
                "exists": exists,
                "size_bytes": path.stat().st_size if exists and path.is_file() else None,
                "sha256": compute_sha256(path) if exists and path.is_file() else "",
            }
        )
    return rows


def fixture_corpus_digest(rows: Sequence[Mapping[str, object]]) -> str:
    digest_rows = [
        {
            "id": str(row.get("id") or ""),
            "fixture_count": int(row.get("fixture_count") or 0),
            "test_file_count": int(row.get("test_file_count") or 0),
            "fixture_hash_count": int(row.get("fixture_hash_count") or 0),
            "test_file_hash_count": int(row.get("test_file_hash_count") or 0),
            "area_manifest_hash": str(row.get("area_manifest_hash") or ""),
        }
        for row in rows
    ]
    return hashlib_json({"profile": "fixture-corpus-digest-v1", "areas": digest_rows})


def fixture_release_gate_matrix(rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    matrix_rows = []
    for row in rows:
        gate_row = dict(row.get("release_gate_row") or {})
        if not gate_row:
            gate_row = {
                "area_id": str(row.get("id") or ""),
                "parser": str(row.get("parser") or ""),
                "fixture_count": int(row.get("fixture_count") or 0),
                "test_file_count": int(row.get("test_file_count") or 0),
                "fixture_hash_count": int(row.get("fixture_hash_count") or 0),
                "test_file_hash_count": int(row.get("test_file_hash_count") or 0),
                "expected_edge_case_count": len(row.get("expected_edge_cases") or []),
                "fixture_backed": bool(row.get("fixture_backed")),
            }
        matrix_rows.append({**gate_row, "row_hash": hashlib_json(gate_row)})
    matrix_core = {
        "profile_version": "fixture-release-gate-matrix-v1",
        "item_number": 82,
        "parser_area_count": len(matrix_rows),
        "fixture_backed_count": sum(1 for row in matrix_rows if row.get("fixture_backed")),
        "rows": matrix_rows,
        "release_block_on_missing_fixture": True,
    }
    return {**matrix_core, "matrix_hash": hashlib_json(matrix_core)}


def build_fixture_corpus_trusted_diff(
    rapid_corpus: Mapping[str, object],
    trusted_corpus: Mapping[str, object],
    *,
    trusted_tool: str = "fixture-corpus-manifest",
) -> dict[str, object]:
    rapid_index = index_fixture_areas(rapid_corpus.get("areas"))
    trusted_index = index_fixture_areas(trusted_corpus.get("areas"))
    mismatches = compare_indexed_manifests(
        rapid_index,
        trusted_index,
        fields=(
            "fixture_count",
            "test_file_count",
            "fixture_hash_count",
            "test_file_hash_count",
            "fixture_backed",
            "area_manifest_hash",
            "release_gate_row_hash",
        ),
    )
    status = "pass" if not mismatches and trusted_tool in VALIDATION_TRUSTED_TOOLS else "fail"
    return validation_trusted_diff_result(
        status=status,
        gap_id=PARSER_FIXTURE_CORPUS_GAP_ID,
        blocker=FIXTURE_CORPUS_TRUSTED_DIFF_BLOCKER_82,
        trusted_tool=trusted_tool,
        compared_fields=[
            "area_id",
            "fixture_count",
            "test_file_count",
            "fixture_hash_count",
            "test_file_hash_count",
            "fixture_backed",
            "area_manifest_hash",
            "release_gate_row_hash",
        ],
        mismatches=mismatches,
    )


def index_fixture_areas(rows: object) -> dict[str, Mapping[str, object]]:
    indexed: dict[str, Mapping[str, object]] = {}
    if not isinstance(rows, list):
        return indexed
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        area_id = str(row.get("id") or "")
        if not area_id:
            continue
        indexed[area_id] = {
            "fixture_count": int(row.get("fixture_count") or 0),
            "test_file_count": int(row.get("test_file_count") or 0),
            "fixture_hash_count": int(row.get("fixture_hash_count") or 0),
            "test_file_hash_count": int(row.get("test_file_hash_count") or 0),
            "fixture_backed": bool(row.get("fixture_backed")),
            "area_manifest_hash": str(row.get("area_manifest_hash") or ""),
            "release_gate_row_hash": str(row.get("release_gate_row_hash") or ""),
        }
    return indexed
