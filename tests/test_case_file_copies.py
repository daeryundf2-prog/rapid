"""A case file that is made without the files taken out of the evidence has no copy of them at any place."""

from __future__ import annotations

import base64
import io
import json
import random
import time
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from rapidtriage.core import e01_lazy
from rapidtriage.core.case_package.copies import is_evidence_copy, unknown_place
from rapidtriage.core.vsc import extract_vsc_changes
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.ntfs_volume_gen import VolumeBuilder, build_disk_image
from tests.test_case_file_image import _ok
from tests.test_case_files import (  # noqa: F401 - pc is a fixture
    Pc,
    _ended,
    _import,
    pc,
)

COPIES = (
    "_e01/fs/a.txt", "_e01/ads/29-128-9.bin", "_e01/long/40.bin", "_e01/_system/MFT.bin", "_e01/_system/vss/catalog.bin", "_e01/catalog.jsonl",
    "_e01/fs/ads-map.json", "_e01/fs/_system/deleted_files.jsonl", "_e01/native-partial-1/fs/a.txt", "_e01/a-place-made-later/a.bin", "_e01/a.bin",
    "_e01-previous-1/fs/a.txt", "_disk_image/filesystem/a.txt", "_disk_image/ads/1.bin", "_archive_image/filesystem/a.txt",
    "_virtual_disk/converted/disk.raw", "_virtual_disk/raw-extract/filesystem/a.txt", "_virtual_disk/raw-extract/ads/1.bin",
    "_virtual_disk/raw-extract-previous-1/filesystem/a.txt", "docs-extract/a.txt", "files-extract/Users/a.txt", "files-extract-previous-2/a.txt",
    "files-extract/Users/rapidtriage-extract-manifest.json", "extract/one/a.txt", "extract/one/선택 목록.csv", "extract/one-0123.zip",
    "extract/selection-1/원본 파일/1.jpg", "analyses/one/carved/a.png", "analyses/one/ntfs/MFT.bin", "analyses/one/unalloc/Bitmap.bin",
    "analyses/one/extract/a.txt", "carving/carved/a.png", "artifacts/evidence/Users/gone.bin", "report/evidence/a.txt",
    "rapidtriage-known-good-feeds/evidence/a.bin", "search/evidence/a.db", "analyses/evidence/a.txt", "gone.bin", "carving/carved-previous-1/a.png", "thumbs/a.jpg", "mobile-inner/a.db", "a-folder-made-later/a",
)
RESULTS = (
    "rapidtriage-case.db", "rapidtriage-run-summary.json", "rapidforensic-run-validation-package.audit.json",
    "artifacts/rapidtriage-artifacts-browser.jsonl", "artifacts/manifest-only/rapidtriage-artifacts-a.json",
    "analyses/one/ntfs/rapidtriage-ntfs-meta.json", "processing-snapshot.json", "search/history.sqlite",
    "_e01/rapidtriage-e01-stage-status.json", "_e01/_system/deleted_files.jsonl", "_disk_image/ads-map.json", "_disk_image/fls-rpl.txt",
    "_virtual_disk/raw-extract/extraction-failures.json", "files-extract/rapidtriage-extract-manifest.json",
    "docs-extract-previous-1/rapidtriage-extract-manifest.json", "extract/one/rapidtriage-extract-manifest.json", "extract/selection-1/선택 목록.xlsx",
    "extract/selection-1.audit.json", "analyses/one/rows.jsonl", "carving/rapidtriage-carve.json", "mobile-inner/rapidtriage-mobile-inner.json",
    "rapidtriage-case-report-history/1/rapidtriage-case-report.md",
)


def test_every_place_is_a_result_or_a_copy() -> None:
    assert [name for name in COPIES if not is_evidence_copy(name)] == []
    assert [name for name in RESULTS if is_evidence_copy(name)] == []
    told = {name: place for name in COPIES if (place := unknown_place(name))}
    assert told == {
        "a-folder-made-later/a": "a-folder-made-later", "gone.bin": "gone.bin", "artifacts/evidence/Users/gone.bin": "artifacts/evidence",
        "report/evidence/a.txt": "report/evidence", "rapidtriage-known-good-feeds/evidence/a.bin": "rapidtriage-known-good-feeds/evidence",
        "search/evidence/a.db": "search/evidence", "analyses/evidence/a.txt": "analyses/evidence",
    }


def _evidence(image: Path) -> dict[str, bytes]:
    """Write an NTFS image; a piece of each of its files that is no text, by what holds it."""
    numbers, pieces, volume = random.Random(5), {}, VolumeBuilder(3)

    def content(name: str, size: int) -> bytes:
        made = b"\xff\x00" + numbers.randbytes(size)
        pieces[name] = made[:120]
        return made

    picture = io.BytesIO()
    Image.frombytes("RGB", (64, 64), numbers.randbytes(64 * 64 * 3)).save(picture, "PNG")
    pieces["picture"] = picture.getvalue()[200:320]
    documents = volume.makedirs("Users", "kim", "Documents")
    volume.add_file(documents, "photo.png", picture.getvalue())
    volume.add_file(documents, "plain.bin", content("file", 30_000))
    volume.add_file(documents, "notes.txt", b"resident body " * 10, ads={"hidden": content("stream", 20_000)})
    volume.add_file(documents, "small.bin", content("file in the MFT", 130))
    volume.add_file(documents, "gone.bin", content("deleted file", 9_000), deleted=True)
    image.parent.mkdir()
    build_disk_image(image, bulk_files=20, bulk_dirs=2, builder=volume)
    return pieces


def _holders(contents: dict[str, bytes], pieces: dict[str, bytes]) -> dict[str, list[str]]:
    """The files that hold a piece of the evidence, as it is or as Base64, by piece."""
    def spellings(piece: bytes) -> list[bytes]:
        return [piece, *(base64.b64encode(piece[skip : skip + 90]) for skip in range(3))]

    found = {name: [path for path, data in contents.items() if any(text in data for text in spellings(piece))] for name, piece in pieces.items()}
    return {name: paths for name, paths in found.items() if paths}


def _analysed(client: TestClient, run: str, answer: dict) -> None:
    analysis, ends = answer.get("analysis_id") or answer.get("export_id"), time.monotonic() + 60
    while (state := _ok(client.get(f"/api/runs/{run}/analyses/{analysis}")))["status"] in ("queued", "running") and time.monotonic() < ends:
        time.sleep(0.05)
    assert state["status"] == "completed", state


def _tree(root: Path) -> dict[str, bytes]:
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in root.rglob("*") if path.is_file()}


def test_no_copy_of_the_evidence_goes_along_when_the_examiner_leaves_them_out(pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    here, there, folder = pc("sender"), pc("receiver"), tmp_path / "run"
    pieces = _evidence(tmp_path / "증거" / "disk.raw")
    case = _ok(here.post("/api/cases", json={"case_number": "7"}))["case"]["case_id"]
    body = {"path": str(tmp_path / "증거" / "disk.raw"), "source_type": "raw", "evidence_number": "1"}
    item = _ok(here.post(f"/api/cases/{case}/evidence", json=body))["evidence"]["citation_id"]
    wanted = {"evidence_citation_id": item, "mode": "recovery", "output_dir": str(folder), "extract": True, "wait": True}
    run = _ok(here.post(f"/api/cases/{case}/runs", json=wanted))["run"]["run_id"]
    url = f"/api/runs/{run}"
    [photo] = (folder / "_disk_image" / "filesystem").rglob("photo.png")
    assert here.get(f"{url}/source-thumbnail", params={"path": str(photo)}).status_code == 200
    extract = _ok(here.post(f"{url}/extract", json={"rows": [{"path": str(photo)}]}))["download_url"]
    assert here.get(extract).status_code == 200
    rows = [{"collection": "files", "locator": f"/candidates/{number}"} for number in range(3)]
    _analysed(here, run, _ok(here.post(f"{url}/selection-export", json={"rows": rows, "format": "csv", "include_files": True})))
    _analysed(here, run, _ok(here.post(f"{url}/analyses", json={"kind": "carve", "options": {"extract": True}})))
    _ok(here.post(f"{url}/bookmarks", json={"source": "files", "pointer": "/candidates/0", "include_in_report": True}))
    for _twice in range(2):
        _ok(here.post(f"{url}/case-report", json={}))
        _ok(here.post(f"{url}/reviewer-bundle", json={}))

    made = _tree(folder)
    assert [name for name in made if is_evidence_copy(name) and unknown_place(name)] == [], "a new folder of a run is listed in case_package/copies.py"
    kept = _holders(made, pieces)
    assert set(kept) == set(pieces)
    assert {path.split("/")[0] for paths in kept.values() for path in paths} >= {"_disk_image", "analyses", "extract"}
    live, shadow = tmp_path / "지금", tmp_path / "섀도 복사본"
    for place, size in ((live, 10), (shadow, 120)):
        (place / "Users").mkdir(parents=True)
        (place / "Users" / "plain.bin").write_bytes(pieces["file"][:size])
    copied = extract_vsc_changes(live, [shadow], folder / "artifacts")
    assert copied["copied"], copied["summary"]
    (folder / "a-folder-made-later").mkdir()
    (folder / "a-folder-made-later" / "copy.bin").write_bytes(pieces["file"])

    # WHY: format: what a run that reads its image on demand keeps beside the files; the catalog has the first bytes of each of them.
    stage = folder / "_disk_image"
    e01_lazy.write_plan(stage / e01_lazy.PLAN_FILE_NAME, [], {"extract_dir": str(stage / "filesystem")})
    (stage / "catalog.jsonl").write_bytes(b'{"head": "' + base64.b64encode(pieces["file"]) + b'"}\n')
    for name in (e01_lazy.STATS_FILE_NAME, e01_lazy.FILLED_FILE_NAME, e01_lazy.SERVER_LOG_NAME, e01_lazy.UNREAD_FILE_NAME):
        (stage / name).write_text("{}\n", encoding="utf-8")

    (tmp_path / "usb").mkdir()
    planned = _ok(here.get(f"/api/cases/{case}/file", params={"extracted": False}))
    _ok(here.post(f"/api/cases/{case}/file", json={"path": str(tmp_path / "usb" / "a.rapidcase"), "extracted": False}))
    package = _ended(here)
    with zipfile.ZipFile(package) as archive:  # type: ignore[call-overload]
        sent = {name: archive.read(name) for name in archive.namelist()}
    assert _holders(sent, pieces) == {}
    stayed = [name for name in _tree(folder) if is_evidence_copy(name)]
    assert {name.removeprefix("runs/1/") for name in sent if name.startswith("runs/1/")}.isdisjoint(stayed)
    assert not any("/thumbs/" in name for name in sent)
    size = sum((folder / name).stat().st_size for name in stayed)
    assert (planned["extracted_count"], planned["extracted_bytes"]) == (len(stayed), size)
    left = json.loads(sent["rapidcase.json"])["copies_left_out"]
    assert (left["files"], left["size"]) == (len(stayed), size)

    told = _ok(there.post("/api/case-files/inspect", json={"path": str(package)}))
    assert (told["extracted_files"], told["copies_left_out"]) == (False, left)
    names = [entry["name"] for entry in told["left_out"] if "/rapidtriage-lazy-tree" not in entry["name"]]
    assert names[0].endswith("/선택 목록.csv") and names[1:] == ["runs/1/a-folder-made-later", "runs/1/artifacts/evidence"]
    result = _import(there, package)["result"]  # type: ignore[arg-type]
    assert _holders(_tree(Path(result["folder"])), pieces) == {}
    [received] = result["run_ids"]
    assert there.get(f"/api/runs/{received}/files").json()["candidates"]
    assert there.get(extract.replace(run, received)).status_code == 409
