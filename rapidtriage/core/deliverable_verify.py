"""Re-check a received deliverable against the hashes recorded in it (``rapidtriage verify``).

Works on a PC that has nothing but the deliverable: recorded absolute paths are mapped onto the
received files and never opened where they point. Every recorded hash of a delivered file is computed
again, as is the audit hash chain. A match means that records and files agree. The records are not
signed, so it proves neither who made them nor that both were not replaced together.
"""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import BinaryIO

from .audit import AUDIT_HASH_WORKERS
from .case_package.contents import only_for_one_pc, program_database
from .case_report import CASE_REPORT_EXPORTS
from .compare import stable_payload_sha256
from .deliverable_files import (
    CHUNK_BYTES,
    DeliverableError,
    DeliverableFiles,
    FolderFiles,
    ZipFiles,
    safe_relative,
)
from .e01_extract_engine import E01_CATALOG_FILE_NAME
from .e01_lazy import (
    FILLED_FILE_NAME,
    PLAN_FILE_NAME,
    SERVER_LOG_NAME,
    STAGE_FOLDERS,
    STATS_FILE_NAME,
    TREE_NAMES,
)
from .emptied_results import EMPTIED_NAME
from .report_run_record import RUN_AUDIT_NAME, mapping, rows
from .run.persist import CASE_DB_FILE_NAME
from .run.progress import RUN_PROGRESS_FILE_NAME
from .run_summary_file import RECEIVED_FILES_NAME, RECEIVED_NAME
from .source_paths import recorded_path

BUNDLE_MANIFEST_NAME = "rapidtriage-bundle-manifest.json"
TAMPER_AUDIT_NAME = "rapidtriage-tamper-evident-audit-bundle.json"
COURT_INDEX_NAME = "rapidtriage-court-exhibit-index.json"
READINESS_NAME = "rapidtriage-submission-readiness.json"
EXPORTS_NAME = CASE_REPORT_EXPORTS["manifest"]
CASE_DB_NAMES = frozenset({CASE_DB_FILE_NAME, f"{CASE_DB_FILE_NAME}-wal", f"{CASE_DB_FILE_NAME}-shm"})
MAX_RECORD_BYTES = 512 * 1024**2
MAX_ZIP_RECORD_BYTES = 128 * 1024**2
MAX_SIDECAR_BYTES = 4096

STATUS_LABELS = {
    "pass": "일치",
    "missing": "없음",
    "changed": "변경됨",
    "extra": "기록에 없는 파일",
    "broken": "체인 끊김",
    "unsafe": "위험한 항목",
    "unreadable": "읽을 수 없음",
    "unverified": "확인 못 함",
}
SCOPE_NOTE = (
    "이 확인은 파일과 그 안에 기록된 해시가 서로 맞는지만 봅니다. 기록에 전자서명이 없으므로 누가 만들었는지(진위)와 "
    "파일·기록이 함께 바뀌지 않았는지는 증명하지 않습니다. 전달자에게 따로 받은 SHA-256과도 비교하십시오."
)
_SHA256 = re.compile(r"[0-9a-fA-F]{64}")
_WITHOUT_RECORDS = frozenset({".pdf", ".docx", ".xlsx", ".html", ".md", ".csv", ".txt"})
_AUDIT_NAME = re.compile(r"\.audit\.[^./]+$")
# WHY: only these folders hold the run's own records; the same file names elsewhere may be extracted evidence.
_RECORD_FOLDER = re.compile(r"(?:rapidtriage-[a-z-]+-history/[^/]+)?(?:(?:^|/)rapidtriage-reviewer-bundle)?")
# WHY: these keys hold the digest of their own object, but the profile keys also occur as references to
# another object's digest; they are its own only beside a profile_version.
_ROW_HASH_KEYS = ("row_hash", "exhibit_row_hash", "citation_row_hash")
_PROFILE_HASH_KEYS = ("manifest_hash", "matrix_hash", "citation_matrix_hash", "replay_profile_hash", "validation_plan_sha256")


@dataclass(frozen=True, slots=True)
class VerifyItem:
    name: str
    status: str
    detail: str = ""


@dataclass(frozen=True, slots=True)
class _Expected:
    """One recorded hash set of one file."""

    name: str
    hashes: Mapping[str, str]
    size: int | None
    record: str
    recorded_at: str
    from_audit: bool


class _Verification:
    """Collects the records of one deliverable, then compares them with its files.

    ``records`` maps each file that holds hashes to the time it was written; ``reported`` names files
    already in ``items``, which are not also listed as extra."""

    def __init__(self, files: DeliverableFiles) -> None:
        self.files = files
        self.items: list[VerifyItem] = []
        self.notes: list[str] = []
        self.expected: dict[str, list[_Expected]] = {}
        self.records: dict[str, str] = {}
        self.reported: set[str] = set()

    def add(self, name: str, status: str, detail: str = "") -> None:
        self.items.append(VerifyItem(name, status, detail))

    def expect(
        self, name: str, hashes: object, size: object, *, record: str, recorded_at: str, from_audit: bool = False
    ) -> None:
        wanted = {
            algorithm: str(value).lower()
            for algorithm, value in mapping(hashes).items()
            if algorithm in ("md5", "sha1", "sha256") and value
        }
        if not _SHA256.fullmatch(wanted.get("sha256", "")):
            self.add(name, "unverified", f"{record}에 이 파일의 SHA-256이 없음")
            self.reported.add(name)
            return
        self.expected.setdefault(name, []).append(
            _Expected(name, wanted, size if isinstance(size, int) else None, record, recorded_at, from_audit)
        )

    def load(self, name: str) -> Mapping[str, object] | None:
        size = self.files.size(name)
        if size is None:
            return None
        limit = MAX_ZIP_RECORD_BYTES if isinstance(self.files, ZipFiles) else MAX_RECORD_BYTES
        if size > limit:
            self.reported.add(name)
            self.add(name, "unreadable", f"기록 파일이 {limit // 1024**2}MiB를 넘어 읽지 않음")
            return None
        try:
            with self.files.open(name) as handle:
                payload = json.loads(handle.read(limit + 1))
        except (OSError, ValueError, RecursionError, MemoryError, zipfile.BadZipFile, zlib.error, EOFError) as exc:
            self.reported.add(name)
            self.add(name, "unreadable", f"기록 파일을 해석할 수 없음: {exc}")
            return None
        if not isinstance(payload, Mapping):
            self.reported.add(name)
            self.add(name, "unreadable", "기록 파일의 형식이 다름")
            return None
        return payload

    def compare(self, *, extras: bool) -> None:
        """Hash every recorded file once; with ``extras`` also name the files no record lists."""
        present = [name for name in self.expected if self.files.size(name) is not None]
        digests = self._digests(present)
        refused = {name for name, _status, _reason in self.files.problems}
        for name, records in self.expected.items():
            if name in refused:
                continue
            if self.files.size(name) is None:
                self.add(name, "missing", f"{records[-1].record}에 기록된 파일이 전달물에 없음")
            elif isinstance(digests[name], str):
                self.add(name, "unreadable", str(digests[name]))
            else:
                self._compare_file(name, records, digests[name])  # type: ignore[arg-type]
        for name, status, reason in self.files.problems:
            self.add(name, status, reason)
        self.notes.extend(self.files.notes)
        if extras:
            for name in self.files.names():
                if name not in self.expected and name not in self.records and name not in self.reported:
                    self.add(name, "extra", "어느 기록에도 해시가 없음")

    def _digests(self, names: Sequence[str]) -> dict[str, dict[str, object] | str]:
        def digest(name: str) -> dict[str, object] | str:
            algorithms = {algorithm for item in self.expected[name] for algorithm in item.hashes}
            try:
                with self.files.open(name) as handle:
                    return _hash_stream(handle, algorithms)
            except (OSError, zipfile.BadZipFile, zlib.error, EOFError, RuntimeError) as exc:
                return f"내용을 끝까지 읽을 수 없음: {exc}"

        if isinstance(self.files, ZipFiles):
            return {name: digest(name) for name in names}
        with ThreadPoolExecutor(max_workers=AUDIT_HASH_WORKERS, thread_name_prefix="rapidtriage-verify") as pool:
            return dict(zip(names, pool.map(digest, names), strict=True))

    def _compare_file(self, name: str, records: Sequence[_Expected], digest: Mapping[str, object]) -> None:
        failing = [item for item in records if not _matches(item, digest)]
        matching = [item for item in records if item not in failing]
        newest_match = max((item.recorded_at for item in matching), default="")
        # WHY: a file written again after an audit has a newer digest on record; only an audit may be superseded.
        still_failing = [item for item in failing if not (item.from_audit and newest_match > item.recorded_at)]
        base = name.rpartition("/")[2]
        if still_failing and (base == BUNDLE_MANIFEST_NAME or _AUDIT_NAME.search(base)) and (
            self.records.get(name, "") > max(item.recorded_at for item in still_failing)
        ):
            self.add(name, "unverified", f"{still_failing[0].record} 이후 다시 쓴 기록 파일이라 비교할 해시가 없음")
        elif still_failing:
            item = still_failing[0]
            self.add(
                name, "changed",
                f"{item.record}의 기록과 다름: 기록 SHA-256 {item.hashes['sha256']}, 지금 {digest['sha256']}",
            )
        elif failing:
            self.add(name, "pass", f"{failing[0].record} 이후 다시 만들어진 파일이며 나중 기록과 일치")
        else:
            self.add(name, "pass")


def _hash_stream(handle: BinaryIO, algorithms: set[str]) -> dict[str, object]:
    hashers = {name: hashlib.new(name, usedforsecurity=name == "sha256") for name in algorithms}
    size = 0
    while chunk := handle.read(CHUNK_BYTES):
        size += len(chunk)
        for hasher in hashers.values():
            hasher.update(chunk)
    return {"size": size, **{name: hasher.hexdigest() for name, hasher in hashers.items()}}


def _matches(item: _Expected, digest: Mapping[str, object]) -> bool:
    if item.size is not None and item.size != digest["size"]:
        return False
    return all(digest[algorithm] == value for algorithm, value in item.hashes.items())


def verify_deliverable(target: Path) -> dict[str, object]:
    """Verify a bundle ZIP, a bundle or run output folder, or one audit JSON file."""
    result: dict[str, object] = {"command": "verify", "target": str(target)}
    try:
        if target.is_dir():
            kind, check = _verify_folder(target)
        elif target.is_file():
            with target.open("rb") as handle:
                starts = handle.read(2)
                if target.suffix.lower() in _WITHOUT_RECORDS and not _AUDIT_NAME.search(target.name):
                    kind, check = _file_without_records(target, handle)
                elif starts == b"PK":
                    kind = "bundle-zip"
                    result["archive_sha256"], check = _verify_zip(target, handle)
                else:
                    kind, check = _verify_record(target)
        else:
            raise DeliverableError("파일이나 폴더가 없습니다. 경로를 확인하십시오")
    except (DeliverableError, OSError) as exc:
        return {**result, "kind": "unknown", **_verdict([VerifyItem(target.name, "unreadable", str(exc))], [])}
    return {**result, "kind": kind, **_verdict(check.items, check.notes)}


def _file_without_records(target: Path, handle: BinaryIO) -> tuple[str, _Verification]:
    """A report or workbook on its own: genuine or not, nothing in it says what its hash was."""
    check = _Verification(FolderFiles(target.parent, listed=False))
    handle.seek(0)
    check.add(
        target.name, "unverified",
        f"이 형식의 파일에는 비교할 해시 기록이 들어 있지 않습니다. 이상이 있다는 뜻이 아닙니다. 지금 SHA-256은 {_hash_stream(handle, {'sha256'})['sha256']}이며, "
        "전달자에게 받은 값과 비교하거나 이 파일이 든 번들 ZIP 또는 폴더를 지정하십시오",
    )
    return "file", check


def _verdict(items: Sequence[VerifyItem], notes: Sequence[str]) -> dict[str, object]:
    counts = Counter(item.status for item in items)
    if set(counts) - {"pass", "unverified"}:
        verdict = "failed"
    elif counts["unverified"] or not counts["pass"]:
        verdict = "incomplete"
    else:
        verdict = "passed"
    return {
        "verdict": verdict,
        "counts": {status: counts[status] for status in STATUS_LABELS},
        "items": [asdict(item) for item in items],
        "notes": list(notes),
        "scope": SCOPE_NOTE,
    }


def _verify_zip(target: Path, handle: BinaryIO) -> tuple[str, _Verification]:
    handle.seek(0)
    archive_sha256 = str(_hash_stream(handle, {"sha256"})["sha256"])
    files = ZipFiles(handle)
    try:
        check = _Verification(files)
        _read_bundle(check, "")
        check.compare(extras=True)
    finally:
        files.close()
    sidecar = target.with_name(f"{target.name}.sha256")
    recorded = _sidecar_sha256(FolderFiles(target.parent, listed=False), sidecar.name)
    if recorded is None:
        check.notes.append(
            f"ZIP 옆에 {sidecar.name} 파일이 없어 ZIP 전체의 SHA-256은 비교하지 않았습니다. 전달자에게 받은 값과 직접 비교하십시오"
        )
    elif not recorded:
        check.add(target.name, "unverified", f"{sidecar.name}에서 SHA-256을 읽을 수 없음")
    elif recorded == archive_sha256:
        check.add(target.name, "pass", f"{sidecar.name}과 일치")
    else:
        check.add(target.name, "changed", f"{sidecar.name}의 기록과 다름: 기록 {recorded}, 지금 {archive_sha256}")
    return archive_sha256, check


def _sidecar_sha256(files: DeliverableFiles, name: str) -> str | None:
    """The hash in a ``.sha256`` file, ``""`` when it holds none, ``None`` without the file."""
    if files.size(name) is None:
        return None
    with files.open(name) as handle:
        found = _SHA256.match(handle.read(MAX_SIDECAR_BYTES).decode("utf-8", errors="replace"))
    return found.group().lower() if found else ""


def _verify_folder(target: Path) -> tuple[str, _Verification]:
    files = FolderFiles(target)
    check = _Verification(files)
    if files.size(RUN_AUDIT_NAME) is not None:
        _read_run_folder(check)
        _read_received(check)
        check.compare(extras=True)
        check.items = [_case_db_item(item) for item in check.items]
        if any(item.status in ("extra", "changed") for item in check.items):
            check.notes.append(
                "처리 작업이 끝난 뒤 분석이나 내보내기를 하면 새 파일이 생깁니다. "
                "위 항목이 그런 작업의 결과인지 작업 기록과 비교하십시오"
            )
        return "run-folder", check
    if files.size(BUNDLE_MANIFEST_NAME) is None:
        raise DeliverableError(
            f"{RUN_AUDIT_NAME}이나 {BUNDLE_MANIFEST_NAME}이 없어 확인할 기록을 찾지 못했습니다. "
            "처리 작업의 산출물 폴더나 번들 폴더를 지정하십시오"
        )
    _read_bundle(check, "")
    check.compare(extras=True)
    archive_name = f"{target.resolve().name}.zip"
    archive_hash = mapping(mapping(check.load(BUNDLE_MANIFEST_NAME)).get("archive_hashes")).get("sha256")
    beside = FolderFiles(target.resolve().parent, listed=False)
    if archive_hash and beside.size(archive_name) is not None:
        with beside.open(archive_name) as handle:
            current = _hash_stream(handle, {"sha256"})["sha256"]
        check.add(
            archive_name, "pass" if current == str(archive_hash).lower() else "changed",
            f"기록 SHA-256 {archive_hash}, 지금 {current}",
        )
    return "bundle-folder", check


def _case_db_item(item: VerifyItem) -> VerifyItem:
    """The case DB takes every later mark and note, so its hash from the end of the run proves no damage."""
    if item.name not in CASE_DB_NAMES or item.status not in ("changed", "extra"):
        return item
    return VerifyItem(
        item.name, "unverified",
        "판정, 메모, 분석 기록을 저장하는 파일이라 처리가 끝난 뒤에도 바뀝니다. 해시로는 바뀐 내용이 검토 때문인지 알 수 없습니다",
    )


def _verify_record(target: Path) -> tuple[str, _Verification]:
    """One record file: the files it lists are looked up beside it."""
    check = _Verification(FolderFiles(target.parent, listed=False))
    payload = check.load(target.name)
    if payload is None:
        return "record", check
    if not _read_record(check, target.name, payload):
        if payload.get("command") in ("submission-manifest", "validation"):
            with target.open("rb") as handle:
                return _file_without_records(target, handle)
        raise DeliverableError(
            "해시 목록이 없는 JSON입니다. 감사 기록(*.audit.json, rapidtriage-run-audit.json), 번들 매니페스트 또는 해시 체인 파일을 지정하십시오"
        )
    check.compare(extras=False)
    check.notes.append("기록 파일 하나만 확인했습니다. 기록에 없는 파일이 더 있는지 보려면 폴더 전체를 지정하십시오")
    return "record", check


def _read_run_folder(check: _Verification) -> None:
    for name in check.files.names():
        folder, _, base = name.rpartition("/")
        if not _RECORD_FOLDER.fullmatch(folder):
            continue
        if base == BUNDLE_MANIFEST_NAME:
            _read_bundle(check, f"{folder}/" if folder else "")
        elif folder.endswith("rapidtriage-reviewer-bundle"):
            continue
        elif base in (EXPORTS_NAME, RUN_AUDIT_NAME) or _AUDIT_NAME.search(base):
            payload = check.load(name)
            if payload is not None:
                _read_record(check, name, payload)
        elif base.endswith(".zip.sha256"):
            check.records[name] = ""
            recorded = _sidecar_sha256(check.files, name)
            check.expect(name.removesuffix(".sha256"), {"sha256": recorded}, None, record=name, recorded_at="")
    for name in (RUN_AUDIT_NAME, RUN_PROGRESS_FILE_NAME):
        if check.files.size(name) is not None:
            check.records.setdefault(name, "")
            check.notes.append(f"{name}: 이 파일의 해시는 감사 기록에 없어 바뀌었는지 확인할 수 없습니다")
    for plan in [name for stage in STAGE_FOLDERS if check.files.size(name := f"{stage}/{PLAN_FILE_NAME}") is not None]:
        # WHY: provenance: the process that reads the image writes these whenever someone looks at a file, so the audit has no hash of them.
        for name in (plan.removesuffix(PLAN_FILE_NAME) + own for own in (STATS_FILE_NAME, SERVER_LOG_NAME, FILLED_FILE_NAME)):
            if check.files.size(name) is not None:
                check.records.setdefault(name, "")
                check.notes.append(f"{name}: 이미지에서 파일을 읽을 때마다 바뀌는 실행 기록이라 해시가 없습니다. 증거의 내용은 들어 있지 않습니다")


def _read_received(check: _Verification) -> None:
    """A run from the case file of another PC: what the program wrote or left out on the way is no damage.

    WHY: evidence: the list of the case file stands in for the audit of the sender only where that has no hash, for the files of an image
    that is read on demand there, and where the export rewrote the file: for the databases, and for the results without small pictures when
    the audit has the SHA-256 that they had before. Any other difference stays one."""
    if check.files.size(RECEIVED_NAME) is None:
        return
    check.records.update({RECEIVED_NAME: "", RECEIVED_FILES_NAME: ""})
    check.notes.append(f"{RECEIVED_NAME}: 다른 PC에서 받은 사건이라는 표시입니다")
    if check.files.size(RECEIVED_FILES_NAME) is None or (listed := check.load(RECEIVED_FILES_NAME)) is None:
        return
    files = {str(name): str(digest) for name, digest in mapping(listed.get("files")).items()}
    absent = [name for name in check.expected if name not in files and check.files.size(name) is None]
    on_demand = tuple(f"{stage}/{tree}/" for stage in STAGE_FOLDERS if f"{stage}/{PLAN_FILE_NAME}" in absent for tree in TREE_NAMES)
    if on_demand and not any(name.startswith(on_demand) for name in files):
        check.add(on_demand[0], "unverified", "이미지에서 꺼낸 파일을 빼고 내보낸 사건이라 그 파일은 확인할 수 없습니다")
    for name, digest in files.items():
        if name not in check.expected and name.startswith(on_demand) or (
            name in check.expected and program_database(name) and not name.endswith((".json", ".jsonl"))
        ):
            # WHY: provenance: the clocks of the two PCs may differ; the case file is newer than the audit in it all the same.
            check.expect(name, {"sha256": digest}, None, record=RECEIVED_FILES_NAME, recorded_at="9999")
    if EMPTIED_NAME in files and (emptied := check.load(EMPTIED_NAME)) is not None:
        _read_emptied(check, files, {str(now): str(before) for now, before in mapping(emptied.get("files")).items()})
    stayed = []
    for name in absent:
        del check.expected[name]
        if only_for_one_pc(name) or name in [f"{stage}/{E01_CATALOG_FILE_NAME}" for stage in STAGE_FOLDERS]:
            check.notes.append(f"{name}: 보낸 PC에서만 쓰는 기록이라 사건 파일에 담기지 않습니다")
        else:
            stayed.append(name)
    if stayed:
        check.add(stayed[0], "unverified", f"보낸 사건 파일에 담기지 않은 파일입니다(모두 {len(stayed):,}개). 꺼낸 파일을 빼고 내보낸 사건이면 정상입니다")


def _read_emptied(check: _Verification, files: Mapping[str, str], before: Mapping[str, str]) -> None:
    check.expect(EMPTIED_NAME, {"sha256": files[EMPTIED_NAME]}, None, record=RECEIVED_FILES_NAME, recorded_at="9999")
    count = 0
    for name, records in check.expected.items():
        was = before.get(files.get(name, ""))
        if was is None or all(record.hashes["sha256"] != was for record in records):
            continue
        count += 1
        check.expected[name] = [
            replace(record, hashes={"sha256": files[name]}, size=None) if record.hashes["sha256"] == was else record for record in records
        ]
    if count:
        check.notes.append(f"{EMPTIED_NAME}: 내보낼 때 작은 그림과 첨부의 첫 부분을 뺀 결과 {count:,}개는 사건 파일에 적힌 해시로 확인했습니다")


def _read_bundle(check: _Verification, prefix: str) -> None:
    """Every record of the bundle whose files are named ``prefix`` + member name."""
    if check.files.size(prefix + BUNDLE_MANIFEST_NAME) is None:
        check.add(prefix + BUNDLE_MANIFEST_NAME, "missing", "번들 매니페스트가 없어 파일 목록을 확인할 수 없음")
    for base in (BUNDLE_MANIFEST_NAME, EXPORTS_NAME, COURT_INDEX_NAME, TAMPER_AUDIT_NAME, READINESS_NAME):
        payload = check.load(prefix + base) if check.files.size(prefix + base) is not None else None
        if payload is not None:
            _read_record(check, prefix + base, payload)


def _read_record(check: _Verification, name: str, payload: Mapping[str, object]) -> bool:
    """Take the recorded hashes of one record file; ``False`` when it is not a known record."""
    prefix = name[: name.rfind("/") + 1]
    recorded_at = str(payload.get("generated_at") or "")
    if payload.get("command") in ("bundle", "bundle-member-manifest"):
        check.records[name] = recorded_at
        _read_bundle_manifest(check, name, prefix, payload, recorded_at)
    elif payload.get("command") == "case-report.exports":
        for item in mapping(payload.get("files")).values():
            _expect_beside(check, prefix, mapping(item).get("filename"), mapping(item), record=name, recorded_at=recorded_at)
        check.records.setdefault(name, recorded_at)
    elif payload.get("command") in ("tamper-evident-audit-bundle", "court-exhibit-index", None) and (
        "entries" in payload or "output_hashes" in payload or "matrix_hash" in payload
    ):
        check.records.setdefault(name, recorded_at)
        for item in (*rows(payload.get("entries")), *rows(payload.get("output_hashes"))):
            _expect_beside(check, prefix, item.get("path"), item, record=name, recorded_at=recorded_at)
        if "entries" in payload:
            heads = (mapping(payload.get("summary")).get("head_hash"), mapping(payload.get("tamper_evident_manifest")).get("head_hash"))
            _check_chain(check, name, payload.get("entries"), "entry_hash", "previous_entry_hash", heads)
        _check_self_hashes(check, name, payload)
    elif isinstance(mapping(payload.get("integrity")).get("generated_outputs"), list):
        check.records[name] = recorded_at
        _read_audit(check, name, prefix, payload, recorded_at)
    elif "events" in mapping(payload.get("audit_integrity")):
        chain = mapping(payload["audit_integrity"])
        head = mapping(chain.get("summary")).get("head_hash")
        _check_chain(check, name, chain.get("events"), "event_hash", "previous_event_hash", (head,))
    else:
        return False
    return True


def _expect_beside(
    check: _Verification, prefix: str, recorded: object, item: Mapping[str, object], *, record: str, recorded_at: str
) -> None:
    base = recorded_path(str(recorded or "")).name
    if not safe_relative(base):
        check.add(str(recorded), "unsafe", f"{record}의 파일 이름을 쓸 수 없음")
        return
    hashes = item.get("hashes") or {"sha256": item.get("sha256")}
    check.expect(prefix + base, hashes, item.get("size_bytes", item.get("size")), record=record, recorded_at=recorded_at)


def _read_bundle_manifest(
    check: _Verification, name: str, prefix: str, payload: Mapping[str, object], recorded_at: str
) -> None:
    members = payload.get("member_hashes")
    if isinstance(members, Mapping):
        for member, item in members.items():
            _expect_beside(check, prefix, member, mapping(item), record=name, recorded_at=recorded_at)
        check.notes.append(
            f"{name}: 매니페스트 자체의 해시는 자기 안에 적을 수 없습니다. ZIP 전체의 SHA-256으로 확인하십시오"
        )
    else:
        for member in (TAMPER_AUDIT_NAME, READINESS_NAME):
            if check.files.size(prefix + member) is not None:
                check.add(prefix + member, "unverified", "이전 버전의 번들이라 이 파일의 해시가 기록되지 않음. 번들을 다시 받으십시오")
                check.reported.add(prefix + member)
    archive = mapping(payload.get("archive_hashes")).get("sha256")
    if archive and prefix:
        folder = prefix.rstrip("/")
        check.expect(f"{folder}.zip", {"sha256": archive}, None, record=name, recorded_at=recorded_at)


def _read_audit(check: _Verification, name: str, prefix: str, payload: Mapping[str, object], recorded_at: str) -> None:
    provenance = mapping(payload.get("provenance"))
    is_run = payload.get("command") == "run"
    output_dir = str(mapping(provenance.get("options")).get("output_dir") or "") if is_run else ""
    for item in rows(mapping(payload["integrity"]).get("generated_outputs")):
        recorded = str(item.get("path") or "")
        found = _inside(recorded, output_dir) if is_run else _tail_beside(check.files, prefix, recorded)
        if found is None:
            check.add(recorded, "unverified", f"{name}에 기록됐지만 전달물의 어느 파일인지 정할 수 없음(산출물 폴더 밖 경로)")
            continue
        check.expect(
            prefix + found, {"sha256": item.get("sha256")}, item.get("size"),
            record=name, recorded_at=recorded_at, from_audit=True,
        )
    inputs = len(rows(provenance.get("input_files")))
    if inputs:
        check.notes.append(f"{name}: 입력 파일 {inputs}개의 해시는 다시 계산하지 않았습니다(원본 증거 등 전달물에 없는 파일일 수 있음)")


def _inside(recorded: str, output_dir: str) -> str | None:
    """``recorded`` relative to the run's own output folder."""
    if not output_dir:
        return None
    try:
        relative = recorded_path(recorded).relative_to(recorded_path(output_dir)).as_posix()
    except (ValueError, TypeError):
        return None
    return relative if safe_relative(relative) else None


def _tail_beside(files: DeliverableFiles, prefix: str, recorded: str) -> str | None:
    """The longest end of ``recorded`` that exists beside its audit, else the bare file name."""
    path = recorded_path(recorded)
    parts = path.parts[1:] if path.is_absolute() else path.parts
    for start in range(len(parts)):
        tail = "/".join(parts[start:])
        if safe_relative(tail) and files.size(prefix + tail) is not None:
            return tail
    return parts[-1] if parts and safe_relative(parts[-1]) else None


def _check_chain(
    check: _Verification, name: str, entries: object, hash_key: str, previous_key: str, heads: Sequence[object]
) -> None:
    label = f"{name} (해시 체인)"
    previous = ""
    listed = entries if isinstance(entries, list) else []
    for number, entry in enumerate(listed, start=1):
        entry = mapping(entry)
        stored = entry.get(hash_key)
        core = {key: value for key, value in entry.items() if key != hash_key}
        if stored != stable_payload_sha256(core):
            check.add(label, "broken", f"{number}번째 기록의 내용과 해시가 다름")
            return
        if entry.get(previous_key) != previous:
            check.add(label, "broken", f"{number}번째 기록이 앞 기록과 이어지지 않음(삭제·추가·순서 변경)")
            return
        previous = str(stored)
    if any(head != previous for head in heads):
        check.add(label, "broken", "마지막 기록의 해시가 적혀 있는 끝 해시와 다름(뒤쪽 기록이 빠졌을 수 있음)")
    elif not listed:
        check.add(label, "unverified", "체인에 기록이 없음")
    else:
        check.add(label, "pass", f"{len(listed)}개 기록이 이어짐")


def _check_self_hashes(check: _Verification, name: str, payload: Mapping[str, object]) -> None:
    label = f"{name} (내부 기록 해시)"
    count = 0
    for where, item, key in _self_hashed(payload):
        count += 1
        if item[key] != stable_payload_sha256({field: value for field, value in item.items() if field != key}):
            check.add(label, "changed", f"{where or '최상위'} 항목의 내용이 {key}와 다름")
            return
    if count:
        check.add(label, "pass", f"{count}개")


def _self_hashed(payload: Mapping[str, object]) -> Iterator[tuple[str, Mapping[str, object], str]]:
    pending: list[tuple[str, object]] = [("", payload)]
    while pending:
        where, value = pending.pop()
        if isinstance(value, Mapping):
            keys = _ROW_HASH_KEYS + (_PROFILE_HASH_KEYS if "profile_version" in value else ())
            for key in keys:
                if key in value:
                    yield where, value, key
            pending.extend((f"{where}/{key}", child) for key, child in value.items() if isinstance(child, (Mapping, list)))
        elif isinstance(value, list):
            pending.extend((f"{where}/{index}", child) for index, child in enumerate(value) if isinstance(child, (Mapping, list)))


def printable(text: str) -> str:
    """``text`` with characters a terminal would act on shown as escapes (names come from the deliverable)."""
    return "".join(char if char.isprintable() else f"\\u{ord(char):04x}" for char in text)


PASS_LINES_SHOWN = 200
VERDICT_LINES = {
    "passed": "결과: 통과. 기록된 해시와 파일이 모두 일치합니다",
    "incomplete": "결과: 완료하지 못함. 맞지 않는 항목은 없지만 확인하지 못한 항목이 있습니다",
    "failed": "결과: 실패. 맞지 않거나 읽을 수 없는 항목이 있습니다. 이 전달물을 쓰지 말고 전달자에게 다시 요청하거나 차이를 확인하십시오",
}


def print_verification(result: Mapping[str, object], write: Callable[[str], object] = print) -> None:
    """The Korean result, one line per item; long lists of matching files are summed up in a count."""
    items = rows(result.get("items"))
    write(f"확인 대상: {printable(str(result.get('target')))}")
    if result.get("archive_sha256"):
        write(f"ZIP SHA-256: {result['archive_sha256']}")
    passed = [item for item in items if item["status"] == "pass"]
    if len(passed) <= PASS_LINES_SHOWN:
        for item in passed:
            detail = f" — {printable(str(item['detail']))}" if item["detail"] else ""
            write(f"[일치] {printable(str(item['name']))}{detail}")
    else:
        write(f"[일치] {len(passed):,}개 (목록은 --json으로 볼 수 있습니다)")
    for item in items:
        if item["status"] != "pass":
            write(f"[{STATUS_LABELS[str(item['status'])]}] {printable(str(item['name']))} — {printable(str(item['detail']))}")
    notes = result.get("notes")
    for note in notes if isinstance(notes, list) else []:
        write(f"참고: {printable(str(note))}")
    counts = mapping(result.get("counts"))
    write("합계: " + ", ".join(f"{label} {counts.get(status, 0)}" for status, label in STATUS_LABELS.items() if counts.get(status)))
    write(VERDICT_LINES[str(result["verdict"])])
    write(str(result.get("scope")))
