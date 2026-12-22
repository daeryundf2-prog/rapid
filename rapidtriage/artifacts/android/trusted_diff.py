"""Diff of Android rows against a trusted tool's output."""

from __future__ import annotations

from collections.abc import Callable

from .constants import ANDROID_TRUSTED_DIFF_BLOCKERS, ANDROID_TRUSTED_TOOLS


def build_android_trusted_diff(
    number: int,
    rapid_rows: list[dict[str, object]],
    trusted_rows: list[dict[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    blocker = ANDROID_TRUSTED_DIFF_BLOCKERS.get(number, "android-trusted-diff-required")
    rapid_index = index_android_trusted_rows(rapid_rows)
    trusted_index = index_android_trusted_rows(trusted_rows)
    recognized = trusted_tool.strip().lower().replace(" ", "") in {
        item.replace(" ", "").lower() for item in ANDROID_TRUSTED_TOOLS
    }
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        for field, rapid_value in rapid_index[key].items():
            trusted_value = trusted_index[key].get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append(
                    {
                        "android_row_key": key,
                        "field": field,
                        "rapid_value": rapid_value,
                        "trusted_value": trusted_value,
                    }
                )
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": "android-trusted-diff-v1",
        "gap_id": f"#{number}",
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-android-output-as-final",
            "blockers": [] if status == "pass" else [blocker],
        },
    }


def index_android_trusted_rows(rows: list[dict[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        field = trusted_field_reader(row)
        package = field("package", "package_name", "application_id")
        source_path = field("source_path", "path", "file_path")
        data_category = field("data_category", "category")
        manifest_format = field("manifest_format", "manifest")
        permission_count = field("permission_count", "permissions")
        component_count = field("component_count", "components")
        dex_count = field("dex_count")
        native_library_count = field("native_library_count", "native_libraries")
        source_sha256 = field("source_sha256", "sha256")
        key = "|".join(item for item in (package, source_path, data_category, manifest_format) if item)
        if not key:
            continue
        indexed[key] = {
            "package": package,
            "source_path": source_path,
            "data_category": data_category,
            "manifest_format": manifest_format,
            "permission_count": permission_count,
            "component_count": component_count,
            "dex_count": dex_count,
            "native_library_count": native_library_count,
            "source_sha256": source_sha256,
        }
    return indexed


def trusted_field_reader(row: dict[str, object]) -> Callable[..., str]:
    """Reader of a trusted-diff row: the first non-empty field among some aliases, normalized for comparison."""
    normalized = {normalize_android_key(key): value for key, value in row.items()}

    def field(*aliases: str) -> str:
        for alias in aliases:
            value = normalized.get(normalize_android_key(alias))
            if value not in (None, ""):
                return normalized_android_diff_value(value)
        return ""

    return field


def normalize_android_key(value: object) -> str:
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def normalized_android_diff_value(value: object) -> str:
    return " ".join(str(value or "").strip().lower().replace("\\", "/").split())
