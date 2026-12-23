"""Diff of Android rows against a trusted tool's output."""

from __future__ import annotations

from ...core.trusted_diff import compare_trusted_rows
from .._shared import trusted_field_reader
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
    return compare_trusted_rows(
        rapid_index,
        trusted_index,
        trusted_tool=trusted_tool,
        recognized_tools=ANDROID_TRUSTED_TOOLS,
        mode="android-trusted-diff-v1",
        key_label="android_row_key",
        failed_decision="do-not-use-android-output-as-final",
        blockers=[blocker],
        identity={"package", "source_path", "data_category"},
        gap_id=f"#{number}",
    )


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
