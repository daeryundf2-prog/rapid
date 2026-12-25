from __future__ import annotations

import json
import zipfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

from .audit import write_text_atomic
from .case import CaseBookmarkError, case_json_lock
from .case_db.base import normalize_identifier, now_iso
from .search import load_run_summary

CATALOG_VERSION = 1


class CaseCatalogError(ValueError):
    """Raised when a case catalog operation is invalid."""


class CaseCatalog:
    def __init__(self, path: Path):
        self.path = path.expanduser().resolve()

    def load(self) -> dict[str, object]:
        if not self.path.is_file():
            return {"version": CATALOG_VERSION, "updated_at": now_iso(), "cases": []}
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CaseCatalogError(f"could not read case catalog: {self.path}") from exc
        cases = payload.get("cases") if isinstance(payload, Mapping) else None
        if not isinstance(cases, list):
            raise CaseCatalogError("case catalog does not contain a cases list")
        return {"version": CATALOG_VERSION, "updated_at": str(payload.get("updated_at") or now_iso()), "cases": cases}

    def save(self, payload: Mapping[str, object]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        output = {
            "version": CATALOG_VERSION,
            "updated_at": now_iso(),
            "cases": payload.get("cases", []),
        }
        write_text_atomic(self.path, json.dumps(output, ensure_ascii=False, indent=2) + "\n")

    @contextmanager
    def _changing(self) -> Iterator[list[dict[str, object]]]:
        """The cases to change, saved at the end; no other writer comes between the read and the save."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with case_json_lock(self.path):
                cases = [case for case in self.load()["cases"] if isinstance(case, dict)]
                yield cases
                self.save({"cases": cases})
        except CaseBookmarkError as exc:
            raise CaseCatalogError(str(exc)) from exc

    def list_cases(self) -> list[dict[str, object]]:
        payload = self.load()
        return sorted(
            [case for case in payload["cases"] if isinstance(case, dict)],
            key=lambda item: str(item.get("updated_at") or ""),
            reverse=True,
        )

    def add_run(
        self,
        *,
        run_output: Path | Mapping[str, object],
        case_id: str,
        name: str | None = None,
        description: str = "",
        examiner: str = "",
        organization: str = "",
    ) -> dict[str, object]:
        summary = load_run_summary(run_output)
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        with self._changing() as cases:
            return self._add_run_record(
                cases,
                summary,
                normalized_case_id,
                given_case_id=case_id.strip(),
                name=name,
                description=description,
                examiner=examiner,
                organization=organization,
            )

    @staticmethod
    def _add_run_record(
        cases: list[dict[str, object]],
        summary: Mapping[str, object],
        normalized_case_id: str,
        *,
        given_case_id: str,
        name: str | None,
        description: str,
        examiner: str,
        organization: str,
    ) -> dict[str, object]:
        timestamp = now_iso()
        case = next((item for item in cases if item.get("case_id") == normalized_case_id), None)
        if case is None:
            case = {
                "case_id": normalized_case_id,
                "given_case_id": given_case_id,
                "name": name or normalized_case_id,
                "description": description,
                "examiner": examiner,
                "organization": organization,
                "created_at": timestamp,
                "updated_at": timestamp,
                "runs": [],
                "evidence_sources": [],
            }
            cases.append(case)
        else:
            # WHY: "2026/1" and "2026-1" are stored under one id; joining their runs would mix the evidence of two cases.
            # The id itself is what the case list shows, so it means this case unless another name comes with it.
            known_as = str(case.get("given_case_id") or given_case_id)
            other_name = bool(name) and name != case.get("name")
            if known_as != given_case_id and (given_case_id != normalized_case_id or other_name):
                raise CaseCatalogError(
                    f"사건 번호 '{given_case_id}'는 이미 있는 사건 '{known_as}'({case.get('name')})와 같은 번호 "
                    f"'{normalized_case_id}'로 저장됩니다. 같은 사건이면 '{known_as}'로 쓰고, 다른 사건이면 구분되는 번호를 쓰세요."
                )
            case["given_case_id"] = known_as
            case["name"] = name or case.get("name") or normalized_case_id
            case["description"] = description or case.get("description", "")
            case["examiner"] = examiner or case.get("examiner", "")
            case["organization"] = organization or case.get("organization", "")
            case["updated_at"] = timestamp

        run_record = build_run_record(summary)
        runs = case.setdefault("runs", [])
        if not isinstance(runs, list):
            runs = []
            case["runs"] = runs
        runs[:] = [item for item in runs if not isinstance(item, dict) or item.get("summary_path") != run_record["summary_path"]]
        runs.append(run_record)

        evidence_sources = case.setdefault("evidence_sources", [])
        if isinstance(evidence_sources, list):
            source = summary.get("source") if isinstance(summary.get("source"), Mapping) else {}
            source_path = str(source.get("source_path") or summary.get("root") or "")
            if source_path and source_path not in [str(item.get("path")) for item in evidence_sources if isinstance(item, dict)]:
                evidence_sources.append({"path": source_path, "type": source.get("type") or summary.get("input_kind") or ""})

        return case

    def export_case(self, *, case_id: str, output_zip: Path) -> dict[str, object]:
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        case = next((item for item in self.list_cases() if item.get("case_id") == normalized_case_id), None)
        if case is None:
            raise CaseCatalogError(f"case not found: {normalized_case_id}")
        output_zip = output_zip.expanduser().resolve()
        output_zip.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("case-catalog-entry.json", json.dumps(case, ensure_ascii=False, indent=2))
            missing: list[str] = []
            for number, run in enumerate(case.get("runs", []), start=1):
                if not isinstance(run, Mapping):
                    continue
                summary_path = Path(str(run.get("summary_path") or "")).expanduser()
                if summary_path.is_file():
                    archive.write(summary_path, f"runs/{number:03d}/{summary_path.name}")
                else:
                    missing.append(str(summary_path))
        return {
            "case_id": normalized_case_id,
            "archive": str(output_zip),
            "size": output_zip.stat().st_size,
            "missing_run_summaries": missing,
        }

    def import_archive(self, archive_path: Path) -> dict[str, object]:
        archive_path = archive_path.expanduser().resolve()
        if not archive_path.is_file():
            raise CaseCatalogError(f"archive not found: {archive_path}")
        with zipfile.ZipFile(archive_path) as archive:
            try:
                case = json.loads(archive.read("case-catalog-entry.json").decode("utf-8"))
            except (KeyError, json.JSONDecodeError) as exc:
                raise CaseCatalogError("archive does not contain a valid case-catalog-entry.json") from exc
        if not isinstance(case, dict) or not case.get("case_id"):
            raise CaseCatalogError("archive case entry is invalid")
        with self._changing() as cases:
            existing = next((item for item in cases if item.get("case_id") == case["case_id"]), None)
            if existing is not None:
                lost = _run_paths(existing) - _run_paths(case)
                if lost:
                    raise CaseCatalogError(
                        f"같은 사건 번호 '{case['case_id']}'({existing.get('name')})가 이미 있고, 가져올 파일에 없는 처리 작업이 "
                        f"{len(lost)}건 있어 바꾸지 않았습니다: {', '.join(sorted(lost)[:5])}. 다른 목록 파일(--catalog)로 가져오세요."
                    )
                cases.remove(existing)
            case["imported_at"] = now_iso()
            case["updated_at"] = now_iso()
            cases.append(case)
        return case


def _run_paths(case: Mapping[str, object]) -> set[str]:
    runs = case.get("runs")
    return {str(run.get("summary_path") or "") for run in (runs if isinstance(runs, list) else []) if isinstance(run, Mapping)}


def build_run_record(summary: Mapping[str, object]) -> dict[str, object]:
    outputs = summary.get("outputs") if isinstance(summary.get("outputs"), Mapping) else {}
    summary_path = str(outputs.get("summary") or "")
    return {
        "run_id": Path(summary_path).parent.name if summary_path else "",
        "mode": str(summary.get("mode") or ""),
        "root": str(summary.get("root") or ""),
        "output_dir": str(summary.get("output_dir") or (Path(summary_path).parent if summary_path else "")),
        "summary_path": summary_path,
        "added_at": now_iso(),
        "counts": summary.get("summary") if isinstance(summary.get("summary"), Mapping) else {},
    }


def default_case_catalog_path() -> Path:
    return Path.home() / ".rapidtriage" / "case-catalog.json"
