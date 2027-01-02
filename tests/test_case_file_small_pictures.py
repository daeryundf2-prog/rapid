"""The records in a case file without the copies of evidence hold no small picture of a photo and no small attachment either."""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import random
import re
import shutil
import sqlite3
import threading
import time
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import closing, nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from PIL import Image

from rapidtriage.api.app.case_moves import CaseMoves
from rapidtriage.api.app.runops.submission import run_case_memory_appendix
from rapidtriage.core.artifact_profiles import read_payload_record
from rapidtriage.core.case import source_row_sha256
from rapidtriage.core.case_db.schema import register_case_db_functions
from rapidtriage.core.case_package import PackageStopped, plan_export, write_package
from rapidtriage.core.case_package.copies import is_evidence_copy
from rapidtriage.core.case_package.emptied import _rewrite
from rapidtriage.core.case_package.send import ExportPlan, Member, RunToSend
from rapidtriage.core.deliverable_verify import verify_deliverable
from rapidtriage.core.emptied_results import is_row
from rapidtriage.core.sqlite_files import open_read_only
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
    return is_row(output, source_row_sha256(row), reference["row_sha256"])


def _recorded(folder: Path) -> tuple[object, ...]:
    """Every SHA-256 of a row that the case DB recorded, and what guards it."""
    with closing(open_read_only(folder / "rapidtriage-case.db")) as connection:
        register_case_db_functions(connection)
        return (
            connection.execute("SELECT entry_id, ordinal, row_sha256 FROM case_memory_source ORDER BY 1, 2").fetchall(),
            [re.findall(r'"indexed_row_sha256": ?"(\w+)"', text) for (text,) in connection.execute("SELECT rt_artifact_data(data_json, data_blob, data_codec) FROM artifact ORDER BY id")],
            connection.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name").fetchall(),
        )


def _told(client: TestClient, run: str, folder: Path) -> dict[str, object]:
    """What a PC says of the decisions on the rows, and whether the rows are still the ones that were decided on."""
    url = f"/api/runs/{run}"
    marks, notes = _ok(client.get(f"{url}/review-map"))["marks"], [_ok(client.get(f"{url}/memory/RUN-MEM-00000{number}")) for number in (1, 2)]
    store = client.store  # type: ignore[attr-defined]
    return {
        "marks": sorted((mark["collection"], mark["kind"], mark["locator"], mark["note"]) for mark in marks),
        "bookmarks": [_cited_row_is_there(folder, bookmark["reference"]) for bookmark in json.loads((folder / "rapidtriage-case.json").read_bytes())["bookmarks"]],
        "waiting": _ok(client.get(f"{url}/earlier-decisions"))["entries"],
        "index": _ok(client.get(f"{url}/search/index"))["status"],
        "notes": [(note["verify"]["ok"], note["verify"]["warnings"], [source["row_check"]["status"] for source in note["sources"]]) for note in notes],
        "appendix": run_case_memory_appendix(store, run, store.get(run).summary),
    }


def _tells_how_far_it_is_and_stops_at_any_point(run: Path, usb: Path) -> None:
    plan = plan_export({"case": {"case_number": "1"}, "evidence": [], "audit": []}, [RunToSend("r", run, "E-1")], [], extracted=False)
    told: list[tuple[str, int, int]] = []

    def write(name: str, stop_at: int | None) -> None:
        cancelled = threading.Event()

        def progress(*step: object) -> None:
            told.append(step)  # type: ignore[arg-type]
            if len(told) - 1 == stop_at:
                cancelled.set()

        write_package(plan, usb / name, actor="", created_at="", progress=progress, cancelled=cancelled)

    write("whole.rapidcase", None)
    (usb / "whole.rapidcase").unlink()
    parts = [done / total for _step, done, total in told]
    assert parts == sorted(parts) and parts[-1] <= 1
    emptying = [number for number, (step, _done, _total) in enumerate(told) if step == "결과에서 작은 그림 빼기"]
    assert len({parts[number] for number in emptying}) > 5
    there = set(usb.iterdir())
    # WHY: format: the last but one of these steps stands right before the whole database is written again.
    for stop_at in (emptying[0], emptying[len(emptying) // 2], emptying[-2], emptying[-1]):
        told.clear()
        with pytest.raises(PackageStopped):
            write("stopped.rapidcase", stop_at)
        assert len(told) <= stop_at + 2 and set(usb.iterdir()) == there


def test_an_image_that_goes_along_is_not_counted_twice_for_the_free_space(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    giga = 1024**3
    plan = ExportPlan({"evidence": []}, [], [], False, members=[Member("images/1/disk.raw", tmp_path, 500 * giga, 0), Member("runs/1/a.json", tmp_path, giga, 0)])
    moves = object.__new__(CaseMoves)
    monkeypatch.setattr(moves, "_check_folder", lambda _folder: None, raising=False)
    for free, fits in ((504 * giga, True), (502 * giga, False)):
        monkeypatch.setattr(shutil, "disk_usage", lambda _folder, free=free: SimpleNamespace(free=free))
        with nullcontext() if fits else pytest.raises(HTTPException, match="빈 공간"):
            moves._check_destination(tmp_path / "a.rapidcase", plan)


def test_the_records_go_along_without_small_pictures_and_still_fit_the_decisions(pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    here, there, folder, image = pc("sender"), pc("receiver"), tmp_path / "run", tmp_path / "증거" / "disk.raw"
    photos = _photos(image)
    case = _ok(here.post("/api/cases", json={"case_number": "7"}))["case"]["case_id"]
    item = _ok(here.post(f"/api/cases/{case}/evidence", json={"path": str(image), "source_type": "raw", "evidence_number": "1"}))["evidence"]["citation_id"]
    wanted = {"evidence_citation_id": item, "mode": "seizure", "output_dir": str(folder), "wait": True}
    run = _ok(here.post(f"/api/cases/{case}/runs", json=wanted))["run"]["run_id"]
    url = f"/api/runs/{run}"
    opened = _ok(here.post(f"{url}/case-db/ensure", json={}))

    def holding(kind: str, *texts: bytes) -> int:
        lines = (folder / "artifacts" / f"rapidtriage-artifacts-{kind}.jsonl").read_bytes().splitlines()
        return next(number for number, line in enumerate(lines) if all(text in line for text in texts))

    drawing, mail = holding("media-image", b"drawing.psd", b"data:image/"), holding("email", PIN.hex().encode())
    # WHY: format: opencv, which decodes the other photos, is not installed everywhere; the picture in a PSD file needs no decoder.
    photo = holding("media-image", b"small.png", *([b"data:image/"] if importlib.util.find_spec("cv2") else []))
    rows = [{"collection": "artifacts", "kind": kind, "locator": f"/artifacts/{number}"} for kind, number in (("media-image", drawing), ("media-image", photo), ("email", mail))]
    judged = {"database": opened["database"], "case_id": opened["case_id"], "run_id": run, "status": "relevant", "note": "판정", "targets": rows}
    _ok(here.post("/api/case-db/review-batch", json=judged))
    for row in rows:
        _ok(here.post(f"{url}/bookmarks", json={"source": f"artifacts_{row['kind']}", "pointer": row["locator"], "note": "북마크", "include_in_report": True}))
    _ok(here.post(f"{url}/memory", json={"entries": [{"kind": "fact", "text": "사진과 메일", "claim_level": "observed", "sources": [row]} for row in (rows[0], rows[2])]}))
    assert here.get(f"{url}/validation-package/file").status_code == 200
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

    _tells_how_far_it_is_and_stops_at_any_point(folder, tmp_path / "usb")
    assert lasting(_tree(folder)) == before

    result = _import(there, package)["result"]  # type: ignore[arg-type]
    received, [new] = Path(result["folder"]) / "runs" / "1", result["run_ids"]
    ours = _told(here, run, folder)
    assert len(ours["marks"]) >= 3 and ours["bookmarks"] == [True] * 3 and ours["notes"] == [(True, [], ["ok"])] * 2  # type: ignore[arg-type, union-attr]
    assert (ours["waiting"], ours["index"]) == ([], "ready")
    assert "작성 당시와 같음" in ours["appendix"] and "흔적" not in ours["appendix"]  # type: ignore[operator]
    assert _told(there, new, received) == ours
    assert _recorded(received) == _recorded(folder)
    assert "runs/1/rapidforensic-run-validation-package.json" in sent

    def damaged() -> list[str]:
        return [entry["name"] for entry in verify_deliverable(received)["items"] if entry["status"] in ("changed", "missing", "unreadable")]  # type: ignore[index, union-attr]

    assert damaged() == []
    _ok(there.post(f"/api/cases/{result['case_id']}/file", json={"path": str(tmp_path / "usb" / "b.rapidcase"), "extracted": False}))
    third = pc("third")
    onward = _import(third, _ended(there))["result"]  # type: ignore[arg-type]
    assert _told(third, onward["run_ids"][0], Path(onward["folder"]) / "runs" / "1") == ours
    assert not [entry for entry in verify_deliverable(Path(onward["folder"]) / "runs" / "1")["items"] if entry["status"] == "changed"]  # type: ignore[index, union-attr]
    records = received / "artifacts" / "rapidtriage-artifacts-media-image.jsonl"
    lines = records.read_bytes().split(b"\n")
    assert b"Pictures" in lines[drawing]
    lines[drawing] = lines[drawing].replace(b"Pictures", b"Picturez")
    records.write_bytes(b"\n".join(lines))
    assert damaged() == ["artifacts/rapidtriage-artifacts-media-image.jsonl"]
    changed = _told(there, new, received)
    assert changed["notes"] == [(False, [{"locator": f"/artifacts/{drawing}", "type": "hash-mismatch"}], ["hash-mismatch"]), (True, [], ["ok"])]
    assert changed["bookmarks"] != [True] * 3 and "작성 당시와 다름" in changed["appendix"]  # type: ignore[operator]


def test_a_value_is_taken_out_wherever_the_file_is_cut_and_evidence_text_stays(tmp_path: Path) -> None:
    picture = '"data_uri": "data:image/png;base64,' + "QUJD" * 20_000 + '"'
    quoted = json.dumps({"text": '{"data_uri": "data:image/png;base64,QUJD"}', "bounded_preview_hex": ""})
    row = f'{{"a": 1, {picture}, "bounded_preview_hex":"00ff"}}\n{quoted}\n'.encode()
    for spare in (0, 1, 7, 30, 40, 70_000, 80_030, 80_050, 80_090):
        source, target = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
        source.write_bytes(b" " * (1024 * 1024 - spare) + row * 3)
        _rewrite(source, target)
        content = target.read_bytes()
        assert len(content) == source.stat().st_size
        found = [json.loads(line) for line in content.decode().splitlines()]
        assert found == [{"a": 1, "data_uri": "", "bounded_preview_hex": ""}, json.loads(quoted)] * 3, spare
