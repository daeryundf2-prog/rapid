"""A picture of a thumbnail cache is read from its place in the cache file, and only while the bytes are the recorded ones."""

from __future__ import annotations

import io
import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from rapidtriage.api.app import create_app
from rapidtriage.artifacts.windows.thumbcache import parse_thumbcache_file
from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.test_rapidtriage_recovery_kinds import USER, logged
from tests.test_rapidtriage_thumbcache_entries import sample_cache_bytes
from tests.test_recycled_folder import _swept

TOKEN = "rapidtriage-test-token"


class Run:
    def __init__(self, client: TestClient, run_id: str, cache: Path) -> None:
        self.client, self.run_id, self.cache = client, run_id, cache
        entries = parse_thumbcache_file(cache)["entries"]
        self.entry = next(entry for entry in entries if entry["decode_status"] == "decoded")  # type: ignore[attr-defined, index]

    def get(self, headers: dict[str, str] | None = None, **changed: object) -> object:
        params = {"path": str(self.cache), "offset": self.entry["data_offset"], "length": self.entry["data_size"], "sha256": self.entry["data_sha256"], **changed}
        return self.client.get(f"/api/runs/{self.run_id}/source-embedded-picture", params=params, headers=headers)


def _import(output: Path, root: Path, store: RunJobStore) -> str:
    output.mkdir()
    summary = output / "rapidtriage-run-summary.json"
    summary.write_text(json.dumps({
        "profile_version": "rapidtriage-run-summary-v1", "mode": "fraud", "root": str(root), "output_dir": str(output),
        "source": {"type": "folder", "source_path": str(root), "analysis_root": str(root)}, "outputs": {"summary": str(summary)},
    }), encoding="utf-8")
    return store.import_completed_run(output).run_id


@pytest.fixture
def run(tmp_path: Path) -> Iterator[Run]:
    root = tmp_path / "evidence"
    root.mkdir()
    cache = root / "thumbcache_256.db"
    cache.write_bytes(sample_cache_bytes())
    store = RunJobStore()
    with TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN}) as client:
        yield Run(client, _import(tmp_path / "run", root, store), cache)
    store._executor.shutdown()


def test_the_picture_comes_as_a_small_jpeg_and_never_as_the_bytes_of_the_evidence(run: Run) -> None:
    small = run.get(size=16)
    with Image.open(io.BytesIO(small.content)) as image:
        assert (image.format, max(image.size) <= 16) == ("JPEG", True)
    assert run.get(size=16, headers={"If-None-Match": small.headers["etag"]}).status_code == 304
    assert not (run.cache.parent.parent / "run" / "thumbs").exists()

    photo = run.cache.with_name("photo.png")
    photo.write_bytes(run.cache.read_bytes()[run.entry["data_offset"] :][: run.entry["data_size"]])
    whole = run.get(path=str(photo), offset=0)
    assert (whole.status_code, whole.headers["content-type"]) == (200, "image/jpeg")


def test_other_bytes_are_never_shown_as_the_picture(run: Run) -> None:
    assert run.get(offset=run.entry["data_offset"] + 1).status_code == 409
    assert run.get(offset=10**9).status_code == 409
    assert run.get(offset=10**30).status_code == 422
    etag = run.get().headers["etag"]
    data = bytearray(run.cache.read_bytes())
    data[run.entry["data_offset"] + 30] ^= 1
    run.cache.write_bytes(bytes(data))
    assert run.get().status_code == 409
    assert run.get(headers={"If-None-Match": etag}).status_code == 409


def test_a_file_outside_the_evidence_is_refused(run: Run, tmp_path: Path) -> None:
    outside = tmp_path / "other.db"
    outside.write_bytes(run.cache.read_bytes())
    assert run.get(path=str(outside)).status_code in (403, 404)


def test_the_pictures_beside_a_deleted_one_say_what_is_known_of_their_content(tmp_path: Path) -> None:
    folder = f"$Recycle.Bin/{USER}/$RAAAAAA"
    swept = _swept(tmp_path, [
        logged("12-a.png", folder=folder), logged("13-b.png", folder=folder, content="reused"),
        logged("14-c.png", folder="Users/x/Pictures", content="reused"),
    ])
    (swept / "15-d.png").write_bytes(b"data")
    store = RunJobStore()
    with TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN}) as client:
        run_id = _import(tmp_path / "run", swept.parent, store)
        page = client.get(f"/api/runs/{run_id}/source-image-gallery", params={"path": str(swept / "12-a.png")}).json()
    store._executor.shutdown()
    assert [(item["name"], item["content"]) for item in page["items"]] == [
        ("12-a.png", "resident"), ("13-b.png", "reused"), ("14-c.png", "reused"), ("15-d.png", "unknown"),
    ]
