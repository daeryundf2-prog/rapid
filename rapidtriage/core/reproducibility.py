"""Compare two completed runs: canonical hash and row count of every output."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Iterable, Mapping
from pathlib import Path

from .artifact_profiles.output_rows import iter_payload_records
from .docs import write_result

VOLATILE_KEYS = {
    "generated_at",
    "audit",
    "output_dir",
    "root",
    "scan_scope_root",
    "path",
    "source_path",
    "analysis_root",
    "output",
    "outputs",
}


class ReproducibilityError(ValueError):
    """Raised when a run to compare cannot be read."""


def build_reproducibility_kit(
    *,
    baseline_run: Path,
    candidate_run: Path,
    output_dir: Path,
) -> dict[str, object]:
    baseline_path, baseline = load_run_summary(baseline_run)
    candidate_path, candidate = load_run_summary(candidate_run)
    output_dir = output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    baseline_hashes = build_output_hashes(baseline)
    candidate_hashes = build_output_hashes(candidate)
    output_names = sorted(set(baseline_hashes) | set(candidate_hashes))
    comparisons = []
    for name in output_names:
        base = baseline_hashes.get(name)
        cand = candidate_hashes.get(name)
        comparisons.append(
            {
                "name": name,
                "status": "match" if base and cand and base["sha256"] == cand["sha256"] else "diff",
                "baseline_sha256": base.get("sha256", "") if base else "",
                "candidate_sha256": cand.get("sha256", "") if cand else "",
                "baseline_record_count": base.get("record_count", 0) if base else 0,
                "candidate_record_count": cand.get("record_count", 0) if cand else 0,
            }
        )
    diff_count = sum(1 for item in comparisons if item["status"] != "match")
    payload = {
        "command": "reproducibility-kit",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": "reproducible" if diff_count == 0 else "differences-detected",
        "baseline_run_summary": str(baseline_path),
        "candidate_run_summary": str(candidate_path),
        "summary": {
            "compared_output_count": len(comparisons),
            "diff_count": diff_count,
            "match_count": len(comparisons) - diff_count,
        },
        "comparisons": comparisons,
        "operator_guidance": [
            "Differences can be caused by parser changes, external tool versions, timestamps, or evidence path changes.",
            "Attach this kit when claiming same-input/same-output reproducibility across releases or workstations.",
        ],
    }
    json_path = output_dir / "rapidtriage-reproducibility-kit.json"
    markdown_path = output_dir / "rapidtriage-reproducibility-kit.md"
    write_result(payload, json_path)
    markdown_path.write_text(render_reproducibility_markdown(payload), encoding="utf-8")
    payload["outputs"] = {"json": str(json_path), "markdown": str(markdown_path)}
    return payload


def load_run_summary(run_output: Path) -> tuple[Path, Mapping[str, object]]:
    path = run_output.expanduser().resolve()
    if path.is_dir():
        path = path / "rapidtriage-run-summary.json"
    if not path.is_file():
        raise ReproducibilityError(f"run summary not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ReproducibilityError(f"invalid run summary JSON: {path}") from exc
    if not isinstance(payload, Mapping) or payload.get("command") != "run":
        raise ReproducibilityError(f"not a RapidTriage run summary: {path}")
    return path, payload


def rows_from_payload(payload: Mapping[str, object]) -> Iterable[tuple[str, Mapping[str, object]]]:
    for key in ("artifacts", "events", "results", "candidates", "indicators", "entries"):
        value = payload.get(key)
        if isinstance(value, list):
            for index, row in enumerate(value):
                if isinstance(row, Mapping):
                    yield f"/{key}/{index}", row


def build_output_hashes(summary: Mapping[str, object]) -> dict[str, dict[str, object]]:
    outputs = summary.get("outputs")
    if not isinstance(outputs, Mapping):
        return {}
    hashes: dict[str, dict[str, object]] = {}
    for name, raw_path in sorted(outputs.items()):
        payload = read_json_path(Path(str(raw_path)))
        if payload is None:
            continue
        # WHY: a run writes artifact rows to a JSONL file beside the JSON output, so the JSON alone never shows a changed row.
        streamed = isinstance(payload, Mapping) and bool(payload.get("records_path") or payload.get("records_file"))
        head = {key: value for key, value in payload.items() if key != "records_path"} if streamed else payload
        hasher = hashlib.sha256(canonical_json(head))
        count = 0
        for _pointer, row in output_rows(payload, Path(str(raw_path))) if isinstance(payload, Mapping) else ():
            count += 1
            if streamed:
                hasher.update(b"\n" + canonical_json(row))
        hashes[str(name)] = {"sha256": hasher.hexdigest(), "record_count": count}
    return hashes


def canonicalize(value: object) -> object:
    if isinstance(value, Mapping):
        return {
            str(key): canonicalize(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
            if str(key) not in VOLATILE_KEYS
        }
    if isinstance(value, list):
        return [canonicalize(item) for item in value]
    return value


def count_records(payload: object) -> int:
    if not isinstance(payload, Mapping):
        return 0
    return sum(1 for _pointer, _row in rows_from_payload(payload))


def read_json_path(path: Path) -> object | None:
    try:
        if not path.is_file() or path.suffix.lower() not in {".json", ""}:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None


def render_reproducibility_markdown(payload: Mapping[str, object]) -> str:
    lines = [
        "# RapidTriage Reproducibility Kit",
        "",
        f"- Status: `{payload.get('status', '')}`",
        f"- Baseline: `{payload.get('baseline_run_summary', '')}`",
        f"- Candidate: `{payload.get('candidate_run_summary', '')}`",
        f"- Diff count: `{payload.get('summary', {}).get('diff_count', 0)}`",
        "",
        "| Output | Status | Baseline records | Candidate records |",
        "| --- | --- | ---: | ---: |",
    ]
    for item in payload.get("comparisons", []):
        if isinstance(item, Mapping):
            lines.append(
                f"| {item.get('name', '')} | {item.get('status', '')} | "
                f"{item.get('baseline_record_count', 0)} | {item.get('candidate_record_count', 0)} |"
            )
    lines.append("")
    return "\n".join(lines)


def canonical_json(value: object) -> bytes:
    return json.dumps(canonicalize(value), sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "surrogatepass")


def output_rows(payload: Mapping[str, object], path: Path) -> Iterable[tuple[str, Mapping[str, object]]]:
    """Every row of an output: the inline arrays, or the JSONL rows an artifact output only previews inline."""
    if payload.get("records_path") or payload.get("records_file"):
        for index, row in enumerate(iter_payload_records(payload, payload_path=path)):
            yield f"/artifacts/{index}", row
        return
    yield from rows_from_payload(payload)
