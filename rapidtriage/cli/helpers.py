"""Shared helpers for rapidtriage CLI subcommand handlers."""

from __future__ import annotations

import argparse
import csv
import errno
import getpass
import json
import os
import stat
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..artifacts.media import MEDIA_HASH_PROFILES
from ..core.audit import audit_path_for, compute_sha256
from ..core.cross_tool import iter_rows as iter_cross_tool_rows
from ..core.evidence_text import PLAIN_ERRORS, json_text
from ..core.json_stream import read_member
from ..core.local_paths import path_within
from ..core.spreadsheet_cells import spreadsheet_csv_cell


def resolved_path(value: str | Path) -> Path:
    return Path(value).expanduser().resolve()


def _unchanged_reports(outputs: tuple[Path, ...]) -> bool:
    """A scan may refresh its own reports in the input folder when the previous audit still matches."""
    *reports, audit = outputs
    if not reports or audit != audit_path_for(reports[0]):
        return False
    try:
        recorded = read_member(audit, "integrity")["generated_outputs"]
        return len(recorded) == len(reports) and all(
            path.stat().st_nlink == 1 and row["path"] == str(path) and row["sha256"] == compute_sha256(path)
            for path, row in zip(reports, recorded)
        )
    except (OSError, ValueError, KeyError, TypeError):
        return False


def check_output_paths(parser: argparse.ArgumentParser, outputs: tuple[Path, ...], inputs: Iterable[Path]) -> None:
    """Compare file identities before writing any result, including automatically named files."""
    if len(set(outputs)) != len(outputs):
        parser.error("결과와 보고서, 감사 기록은 서로 다른 파일로 지정하세요.")
    destinations = []
    for target in outputs:
        try:
            info = target.stat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            parser.error(f"출력 파일을 확인할 수 없습니다. {exc}")
        if any(os.path.samestat(info, previous) for _, previous in destinations):
            parser.error(f"결과와 보고서, 감사 기록이 같은 파일을 가리킵니다. {target}")
        destinations.append((target, info))
    if not destinations:
        return
    for source in inputs:
        try:
            original = source.stat()
        except OSError as exc:
            # A listed parent may now be a file. Optional SQLite sidecars can also exceed the path limit.
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ENAMETOOLONG) or getattr(exc, "winerror", None) == 206:
                continue
            parser.error(f"원본 파일을 확인할 수 없습니다. {exc}")
        if stat.S_ISDIR(original.st_mode) and any(path_within(str(target), str(source)) for target, _ in destinations):
            if not _unchanged_reports(outputs):
                parser.error(f"결과나 감사 기록이 증거 폴더 안의 기존 파일을 덮어씁니다. 다른 이름을 지정하세요. {source}")
        for target, destination in destinations:
            if os.path.samestat(destination, original):
                parser.error(f"결과나 감사 기록이 원본 파일 또는 추출한 파일을 덮어씁니다. 다른 이름을 지정하세요. {target}")


def checked_audit_path(parser: argparse.ArgumentParser, output: Path, *inputs: Path) -> Path:
    audit = audit_path_for(output)
    check_output_paths(parser, (output, audit), inputs)
    return audit


def typed_evidence_path(value: str) -> str:
    """A path of the evidence as the examiner typed it: "~/" is the own home, a name such as "~$report.docx" stays."""
    return value if value.startswith("~$") else os.path.expanduser(value)


def optional_path(value: str | None) -> Path | None:
    """The resolved path of an optional path argument, ``None`` when it is unset or empty."""
    return resolved_path(value) if value else None


def print_json(payload: object) -> None:
    print(json_text(payload, indent=2))


def add_media_hash_argument(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--media-hash-profile", choices=MEDIA_HASH_PROFILES,
        help="Image/video hashing policy. The default (evidence) streams SHA-256 and MD5 together and caps image decoding. "
             "Full adds SHA-1 and restores legacy perceptual hashing.",
    )


def add_eventlog_output_arguments(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--eventlog-structure-rows",
        action="store_true",
        help="Also emit EVTX eventlog-chunk and eventlog-record-candidate structure rows (off by default; counts stay on eventlog-file rows)",
    )
    command.add_argument(
        "--eventlog-record-detail",
        choices=("triage", "full"),
        default=None,
        help="Per-event output shape: triage (default compact projection) or full (every per-event validation/report block)",
    )
    command.add_argument(
        "--eventlog-evtx-engine",
        choices=("auto", "python", "rust"),
        default=None,
        help=(
            "EVTX BinXML decoder: auto (default: rust when rapidcore_native loads, else python with a warning), "
            "python, or rust (same rows; falls back to python with a notice on the eventlog-file row when the "
            "module is not built). Unset: RAPIDTRIAGE_EVTX_ENGINE"
        ),
    )


def eventlog_collector_options(args: argparse.Namespace) -> dict[str, object]:
    """Eventlog collector options requested on the command line (empty = pipeline defaults)."""
    options: dict[str, object] = {}
    if getattr(args, "eventlog_structure_rows", False):
        options["structure_rows"] = True
    record_detail = getattr(args, "eventlog_record_detail", None)
    if record_detail:
        options["record_detail"] = str(record_detail)
    evtx_engine = getattr(args, "eventlog_evtx_engine", None)
    if evtx_engine:
        options["evtx_engine"] = str(evtx_engine)
    return options


def add_rules_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--rules", help="Path to a rapidtriage JSON/YAML or YARA-lite string rule file for matched_rules and IOC lookup")


def resolve_reviewer_identity(explicit: str | None) -> str | None:
    """Resolve reviewer attribution for CLI review marks.

    Precedence: explicit ``--reviewer`` value, then ``RAPIDTRIAGE_REVIEWER``,
    then the local system user. Returns None only when no identity can be
    determined (e.g. getpass fails in a stripped environment).
    """
    if explicit and explicit.strip():
        return explicit.strip()
    env_value = os.environ.get("RAPIDTRIAGE_REVIEWER", "").strip()
    if env_value:
        return env_value
    try:
        user = getpass.getuser().strip()
    except (KeyError, OSError):
        user = ""
    return user or None


def add_web_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help=(
            "Host interface for the local web server; a non-loopback host requires RAPIDTRIAGE_ANALYSIS_ROOTS and "
            "RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS (no output root may overlap an evidence root)"
        ),
    )
    parser.add_argument("--port", type=int, default=8765, help="Port for the local web server")
    parser.add_argument(
        "--auth-token",
        "--token",
        dest="auth_token",
        help="Require X-RapidTriage-Token for API calls (also read from RAPIDTRIAGE_TOKEN or RAPIDTRIAGE_AUTH_TOKEN)",
    )
    parser.add_argument(
        "--remote",
        action="store_true",
        help=(
            "Hardened remote mode: allow non-loopback binding only with a token; keeps auth and Host/Origin gates on. "
            "Requires RAPIDTRIAGE_ANALYSIS_ROOTS and RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS: run paths and the file picker "
            "stay inside them"
        ),
    )
    parser.add_argument("--allow-remote-without-auth", action="store_true", help="Allow non-localhost binding without auth token")
    parser.add_argument("--reload", action="store_true", help="Enable uvicorn reload for UI/API development")
    parser.add_argument("--crash-log-dir", help="Local-only directory for web/API crash reports")


def parse_named_cli_values(
    values: list[str],
    *,
    option_name: str,
    parser: argparse.ArgumentParser,
) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for value in values:
        if "=" not in value:
            parser.error(f"{option_name} must use NAME=VALUE")
        name, raw = value.split("=", 1)
        if not name.strip() or not raw.strip():
            parser.error(f"{option_name} must use NAME=VALUE")
        parsed[name.strip()] = raw.strip()
    return parsed


def load_image_workflow_rows(path: Path, *, max_rows: int = 50000) -> list[dict[str, object]]:
    """Load image workflow comparison rows while preserving nested Rapid JSON.

    Generic cross-tool rows are intentionally flattened for broad artifact diffs.
    Image workflow evidence often keeps partition/source metadata under nested
    `details` blocks, so preserve those rows too before applying field-specific
    normalization in the image trusted-diff layer.
    """
    rows = list(iter_cross_tool_rows(path, max_rows=max_rows))
    if path.suffix.lower() != ".json" or len(rows) >= max_rows:
        return rows[:max_rows]

    raw = json.loads(path.read_text(encoding="utf-8"))
    preserved: list[Mapping[str, object]] = []
    if isinstance(raw, Mapping):
        preserved.append(raw)
        for key in ("artifacts", "events", "results", "records", "rows", "candidates", "entries"):
            value = raw.get(key)
            if isinstance(value, list):
                preserved.extend(item for item in value if isinstance(item, Mapping))
    elif isinstance(raw, list):
        preserved.extend(item for item in raw if isinstance(item, Mapping))

    for item in preserved:
        if len(rows) >= max_rows:
            break
        rows.append(dict(item))
    return rows[:max_rows]


def load_source_read_review_package(path: Path) -> dict[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"failed to read source-read JSON: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"source-read JSON is invalid: {path}") from exc
    package = payload.get("source_citation_package") if isinstance(payload, dict) else None
    if not isinstance(package, dict):
        raise ValueError("source-read JSON is missing source_citation_package")
    return dict(package)


def build_source_read_review_note(package: Mapping[str, object]) -> str:
    review_note = str(package.get("review_note_template") or "").strip()
    citation_text = str(package.get("citation_text") or "").strip()
    package_hash = str(package.get("package_hash") or "").strip()
    if not review_note:
        raise ValueError("source-read JSON does not contain a review_note_template")
    footer = []
    if citation_text:
        footer.append(f"Source citation: {citation_text}")
    if package_hash:
        footer.append(f"Source citation package hash: {package_hash}")
    if footer:
        return f"{review_note}\n" + "\n".join(footer)
    return review_note


def write_kakaotalk_message_residue_csv(payload: dict[str, object], output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    rows = payload.get("chat_message_residues") or []
    fieldnames = [
        "source_path",
        "source_offset",
        "chat_id",
        "log_id",
        "author_id",
        "send_at",
        "send_at_utc",
        "type",
        "deleted",
        "message_text",
        "message_text_length",
        "message_text_sha256",
        "attachment_length",
        "attachment_sha256",
    ]
    with output.open("w", encoding="utf-8-sig", errors=PLAIN_ERRORS, newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict):
                writer.writerow({key: spreadsheet_csv_cell(value) for key, value in row.items()})

__all__ = [
    "add_rules_argument",
    "add_web_arguments",
    "build_source_read_review_note",
    "check_output_paths",
    "checked_audit_path",
    "load_image_workflow_rows",
    "load_source_read_review_package",
    "optional_path",
    "parse_named_cli_values",
    "print_json",
    "resolve_reviewer_identity",
    "resolved_path",
    "write_kakaotalk_message_residue_csv",
]
