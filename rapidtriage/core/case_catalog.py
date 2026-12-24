from __future__ import annotations

import datetime as dt
import json
import zipfile
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path

from .atomic_files import atomic_output, atomic_write_text
from .case_db import normalize_identifier
from .file_lock import FileLockTimeout, exclusive_file_lock
from .search import load_run_summary

CATALOG_VERSION = 1
# WHY: every catalog change holds the lock only for one load-change-save of the evidence catalog (milliseconds); a waiter past this is a stuck writer.
CATALOG_LOCK_TIMEOUT_SECONDS = 30.0


class CaseCatalogError(ValueError):
    """Raised when a case catalog operation is invalid."""


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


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

    @contextmanager
    def _locked(self) -> Iterator[None]:
        """Hold the catalog's cross-process lock for one load-change-save."""
        # WHY: the console and the CLI both load, change and save this evidence catalog; without one lock concurrent saves shared a
        # fixed ``.tmp`` name (FileNotFoundError) and the later save dropped the earlier one's case (round-15 review: 448 of 800).
        try:
            with exclusive_file_lock(self.path.with_name(f"{self.path.name}.lock"), timeout=CATALOG_LOCK_TIMEOUT_SECONDS):
                yield
        except FileLockTimeout as exc:
            raise CaseCatalogError(f"case catalog is busy: {self.path}") from exc

    def _save_locked(self, payload: Mapping[str, object]) -> None:
        output = {
            "version": CATALOG_VERSION,
            "updated_at": now_iso(),
            "cases": payload.get("cases", []),
        }
        atomic_write_text(self.path, json.dumps(output, ensure_ascii=False, indent=2) + "\n")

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
        with self._locked():
            payload = self.load()
            cases = [case for case in payload["cases"] if isinstance(case, dict)]
            timestamp = now_iso()
            case = next((item for item in cases if item.get("case_id") == normalized_case_id), None)
            if case is None:
                case = {
                    "case_id": normalized_case_id,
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
            # WHY: a summary without its own path would match every other such run and replace its evidence record.
            same_run = "summary_path" if run_record["summary_path"] else "output_dir"
            runs[:] = [
                item
                for item in runs
                if not isinstance(item, dict) or not run_record[same_run] or item.get(same_run) != run_record[same_run]
            ]
            runs.append(run_record)

            evidence_sources = case.setdefault("evidence_sources", [])
            if isinstance(evidence_sources, list):
                source = summary.get("source") if isinstance(summary.get("source"), Mapping) else {}
                source_path = str(source.get("source_path") or summary.get("root") or "")
                known = [str(item.get("path")) for item in evidence_sources if isinstance(item, dict)]
                if source_path and source_path not in known:
                    evidence_sources.append({"path": source_path, "type": source.get("type") or summary.get("input_kind") or ""})

            self._save_locked({"cases": cases})
        return case

    def export_case(self, *, case_id: str, output_zip: Path) -> dict[str, object]:
        normalized_case_id = normalize_identifier(case_id, fallback="case")
        case = next((item for item in self.list_cases() if item.get("case_id") == normalized_case_id), None)
        if case is None:
            raise CaseCatalogError(f"case not found: {normalized_case_id}")
        output_zip = output_zip.expanduser().resolve()
        with (
            atomic_output(output_zip) as temporary,
            zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED) as archive,
        ):
            archive.writestr("case-catalog-entry.json", json.dumps(case, ensure_ascii=False, indent=2))
            for number, run in enumerate(case.get("runs", []), start=1):
                if not isinstance(run, Mapping):
                    continue
                summary_path = Path(str(run.get("summary_path") or "")).expanduser()
                if summary_path.is_file():
                    # WHY: every run's summary has the same file name; one shared name left only the last run's
                    # evidence summary after unpacking the archive.
                    archive.write(summary_path, f"runs/{number:03d}/{summary_path.name}")
        return {"case_id": normalized_case_id, "archive": str(output_zip), "size": output_zip.stat().st_size}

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
        with self._locked():
            payload = self.load()
            cases = [item for item in payload["cases"] if isinstance(item, dict) and item.get("case_id") != case["case_id"]]
            case["imported_at"] = now_iso()
            case["updated_at"] = now_iso()
            cases.append(case)
            self._save_locked({"cases": cases})
        return case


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
