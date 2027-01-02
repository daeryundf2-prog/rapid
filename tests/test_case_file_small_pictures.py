"""The records in a case file without the copies of evidence hold no small picture of a photo and no small attachment either."""

from __future__ import annotations

import base64
import io
import json
import random
import re
import sqlite3
import time
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from rapidtriage.core.artifact_profiles import read_payload_record
from rapidtriage.core.case import source_row_sha256
from rapidtriage.core.case_db.schema import register_case_db_functions
from rapidtriage.core.case_package.copies import is_evidence_copy
from rapidtriage.core.case_package.emptied import _rewrite, without_embedded
from rapidtriage.core.deliverable_verify import verify_deliverable
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.ntfs_volume_gen import VolumeBuilder, build_disk_image
from tests.r5_l1_fixtures import psd_bytes
from tests.test_case_file_copies import _analysed, _tree
from tests.test_case_file_image import _ok
from tests.test_case_files import (  # noqa: F401 - pc is a fixture
    Pc,
    _ended,
    _import,
    pc,
)

PIN = b"PIN 4711 \xff\x00 secret"
_PICTURE = re.compile(rb"data:image/[a-z]+;base64,([A-Za-z0-9+/=]{40,})")


def _photos(image: Path) -> dict[str, Image.Image]:
    """Write an image with photos and a mail with a small attachment; the photos by name."""
    numbers, volume, photos = random.Random(7), VolumeBuilder(3), {}
    folder = volume.makedirs("Users", "kim", "Pictures")

    def saved(name: str, size: tuple[int, int], kind: str) -> bytes:
        stream = io.BytesIO()
        photos[name] = Image.frombytes("RGB", (8, 8), numbers.randbytes(192)).resize(size, Image.Resampling.BICUBIC)
        photos[name].save(stream, kind)
        return stream.getvalue()

    volume.add_file(folder, "large.jpg", saved("large.jpg", (800, 600), "JPEG"))
    volume.add_file(folder, "small.png", saved("small.png", (100, 80), "PNG"))
    volume.add_file(folder, "gone.jpg", saved("gone.jpg", (640, 480), "JPEG"), deleted=True)
    volume.add_file(folder, "drawing.psd", psd_bytes(thumbnail=saved("drawing.psd", (80, 60), "JPEG")))
    lines = (
        "From: a@example.com", "To: b@example.com", "Subject: pin", "Date: Wed, 01 May 2024 10:00:00 +0900", "MIME-Version: 1.0",
        "Content-Type: multipart/mixed; boundary=B", "", "--B", "Content-Type: text/plain", "", "body", "--B", "Content-Type: application/octet-stream",
        "Content-Disposition: attachment; filename=pin.bin", "Content-Transfer-Encoding: base64", "", base64.b64encode(PIN).decode(), "--B--", "",
    )  # fmt: skip
    volume.add_file(folder, "pin.eml", "\r\n".join(lines).encode())
    image.parent.mkdir()
    build_disk_image(image, bulk_files=5, bulk_dirs=1, builder=volume)
    return photos


def _contents(data: bytes) -> Iterator[bytes]:
    """The bytes of a file, and what is packed in it: the members of a ZIP, every value of a database and the words of its indexes."""
    yield data
    if data.startswith(b"PK"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for member in archive.namelist():
                yield from _contents(archive.read(member))
    if not data.startswith(b"SQLite format 3"):
        return
    with closing(sqlite3.connect(":memory:")) as connection:
        # WHY: format: a database in memory has no write-ahead log, and these two bytes say that it uses one.
        connection.deserialize(data[:18] + b"\x01\x01" + data[20:])
        register_case_db_functions(connection)
        for table, sql in connection.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table'").fetchall():
            if "fts5" in str(sql):
                connection.execute(f"CREATE VIRTUAL TABLE temp.words USING fts5vocab(main, '{table}', 'row')")
                yield "\n".join(term for (term,) in connection.execute("SELECT term FROM temp.words")).encode("utf-8", "replace")
                connection.execute("DROP TABLE temp.words")
                continue
            for row in connection.execute(f'SELECT * FROM "{table}"'):
                for value in row:
                    found = value.encode("utf-8", "replace") if isinstance(value, str) else value
                    if isinstance(found, bytes):
                        yield found
                        try:
                            yield zlib.decompress(found)
                        except zlib.error:
                            continue


def _pictures(files: dict[str, bytes], photos: dict[str, Image.Image]) -> dict[str, set[str]]:
    """The files in which a photo can be seen, in any size and format, by the name of the photo."""
    seen: dict[str, set[str]] = {}
    for file, data in files.items():
        for content in _contents(data):
            streams = [base64.b64decode(found) for found in _PICTURE.findall(content)]
            for mark in (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff"):
                streams += [content[found.start() :] for found in re.finditer(re.escape(mark), content)]
            for stream in streams:
                try:
                    shown = Image.open(io.BytesIO(stream)).convert("RGB")
                except (OSError, ValueError, SyntaxError):
                    continue
                for name, photo in photos.items():
                    expected = photo.resize(shown.size).tobytes()
                    if sum(abs(one - other) for one, other in zip(expected, shown.tobytes(), strict=True)) < 8 * len(expected):
                        seen.setdefault(name, set()).add(file)
    return seen


def _with_pin(files: dict[str, bytes]) -> set[str]:
    spellings = (PIN, PIN.hex().encode(), base64.b64encode(PIN))
    return {file for file, data in files.items() if any(text in content for content in _contents(data) for text in spellings)}


def _cited_row_is_there(folder: Path, reference: dict[str, str]) -> bool:
    output = folder / "artifacts" / re.split(r"[\\/]", reference["file"])[-1]
    row = read_payload_record(json.loads(output.read_bytes()), int(reference["pointer"].rpartition("/")[2]), payload_path=output)
    return source_row_sha256(row) == reference["row_sha256"]


def _told(client: TestClient, run: str, folder: Path) -> dict[str, object]:
    """What a PC says of the decisions on the rows, and whether the rows are still the ones that were decided on."""
    url = f"/api/runs/{run}"
    marks, memory = _ok(client.get(f"{url}/review-map"))["marks"], json.dumps(_ok(client.get(f"{url}/memory/RUN-MEM-000001")))
    return {
        "marks": sorted((mark["collection"], mark["kind"], mark["locator"], mark["note"]) for mark in marks),
        "bookmarks": [_cited_row_is_there(folder, bookmark["reference"]) for bookmark in json.loads((folder / "rapidtriage-case.json").read_bytes())["bookmarks"]],
        "waiting": _ok(client.get(f"{url}/earlier-decisions"))["entries"],
        "index": _ok(client.get(f"{url}/search/index"))["status"],
        "notes": re.findall(r'"row_sha256_matches": (\w+)', memory),
    }


def test_the_records_go_along_without_small_pictures_and_still_fit_the_decisions(pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    here, there, folder, image = pc("sender"), pc("receiver"), tmp_path / "run", tmp_path / "증거" / "disk.raw"
    photos = _photos(image)
    case = _ok(here.post("/api/cases", json={"case_number": "7"}))["case"]["case_id"]
    item = _ok(here.post(f"/api/cases/{case}/evidence", json={"path": str(image), "source_type": "raw", "evidence_number": "1"}))["evidence"]["citation_id"]
    wanted = {"evidence_citation_id": item, "mode": "seizure", "output_dir": str(folder), "wait": True}
    run = _ok(here.post(f"/api/cases/{case}/runs", json=wanted))["run"]["run_id"]
    url = f"/api/runs/{run}"
    opened = _ok(here.post(f"{url}/case-db/ensure", json={}))
    rows = [{"collection": "artifacts", "kind": kind, "locator": f"/artifacts/{number}"} for kind, number in (("media-image", 0), ("media-image", 1), ("email", 0))]
    judged = {"database": opened["database"], "case_id": opened["case_id"], "run_id": run, "status": "relevant", "note": "판정", "targets": rows}
    _ok(here.post("/api/case-db/review-batch", json=judged))
    for row in rows:
        _ok(here.post(f"{url}/bookmarks", json={"source": f"artifacts_{row['kind']}", "pointer": row["locator"], "note": "북마크", "include_in_report": True}))
    _ok(here.post(f"{url}/memory", json={"entries": [{"kind": "fact", "text": "사진", "claim_level": "observed", "sources": [rows[0]]}]}))
    for kind in ("csv", "json", "xlsx", "html"):
        _analysed(here, run, _ok(here.post(f"{url}/selection-export", json={"rows": rows, "format": kind})))
    _analysed(here, run, _ok(here.post(f"{url}/artifact-export")))
    _ok(here.post(f"{url}/search/index/build", json={}))
    ends = time.monotonic() + 60
    while _ok(here.get(f"{url}/search/index"))["status"] in ("none", "building") and time.monotonic() < ends:
        time.sleep(0.05)

    def lasting(files: dict[str, bytes]) -> dict[str, bytes]:
        return {name: data for name, data in files.items() if not name.endswith(("-wal", "-shm"))}

    before = lasting(_tree(folder))
    results = {name: data for name, data in before.items() if not is_evidence_copy(name)}
    shown = _pictures(results, photos)
    assert {"rapidtriage-case.db", "artifacts/rapidtriage-artifacts-media-image.jsonl"} <= shown["drawing.psd"]
    assert {"rapidtriage-case.db", "artifacts/rapidtriage-artifacts-email.jsonl"} <= _with_pin(results)

    (tmp_path / "usb").mkdir()
    _ok(here.post(f"/api/cases/{case}/file", json={"path": str(tmp_path / "usb" / "a.rapidcase"), "extracted": False}))
    package = _ended(here)
    made = here.get("/api/case-files/current").json()["move"]["result"]
    with zipfile.ZipFile(package) as archive:  # type: ignore[call-overload]
        sent = {name: archive.read(name) for name in archive.namelist()}
    assert (_pictures(sent, photos), _with_pin(sent)) == ({}, set())
    left = json.loads(sent["rapidcase.json"])["copies_left_out"]
    assert (made["pictures_left_out"], made["attachments_left_out"]) == (left["pictures"], left["attachments"]) == (len(shown), 1)
    assert lasting(_tree(folder)) == before

    result = _import(there, package)["result"]  # type: ignore[arg-type]
    received, [new] = Path(result["folder"]) / "runs" / "1", result["run_ids"]
    ours = _told(here, run, folder)
    assert len(ours["marks"]) >= 3 and ours["bookmarks"] == [True] * 3 and ours["notes"] == ["true"]  # type: ignore[arg-type, union-attr]
    assert (ours["waiting"], ours["index"]) == ([], "ready")
    assert _told(there, new, received) == ours

    def damaged() -> list[str]:
        return [entry["name"] for entry in verify_deliverable(received)["items"] if entry["status"] in ("changed", "missing", "unreadable")]  # type: ignore[index, union-attr]

    assert damaged() == []
    _ok(there.post(f"/api/cases/{result['case_id']}/file", json={"path": str(tmp_path / "usb" / "b.rapidcase"), "extracted": False}))
    third = pc("third")
    onward = _import(third, _ended(there))["result"]  # type: ignore[arg-type]
    assert _told(third, onward["run_ids"][0], Path(onward["folder"]) / "runs" / "1") == ours
    assert not [entry for entry in verify_deliverable(Path(onward["folder"]) / "runs" / "1")["items"] if entry["status"] == "changed"]  # type: ignore[index, union-attr]
    records = received / "artifacts" / "rapidtriage-artifacts-media-image.jsonl"
    records.write_bytes(records.read_bytes().replace(b"large.jpg", b"other.jpg"))
    assert damaged() == ["artifacts/rapidtriage-artifacts-media-image.jsonl"]


def test_a_value_is_taken_out_wherever_the_file_is_cut_and_evidence_text_stays(tmp_path: Path) -> None:
    picture = '"data_uri": "data:image/png;base64,' + "QUJD" * 20_000 + '"'
    quoted = json.dumps({"text": '{"data_uri": "data:image/png;base64,QUJD"}', "bounded_preview_hex": ""})
    row = f'{{"a": 1, {picture}, "bounded_preview_hex":"00ff"}}\n{quoted}\n'.encode()
    for spare in (0, 1, 7, 30, 40, 70_000, 80_030, 80_050, 80_090):
        source, target = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
        source.write_bytes(b" " * (1024 * 1024 - spare) + row * 3)
        _rewrite(source, target, without_embedded)
        content = target.read_bytes()
        assert len(content) == source.stat().st_size
        found = [json.loads(line) for line in content.decode().splitlines()]
        assert found == [{"a": 1, "data_uri": "", "bounded_preview_hex": ""}, json.loads(quoted)] * 3, spare
