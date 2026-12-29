from rapidtriage.core.audit import compute_sha256
from rapidtriage.core.run.stages import _copies_match


def test_copy_reuse_requires_unchanged_bytes_and_selection(tmp_path):
    copy = tmp_path / "copy"
    copy.write_bytes(b"one")
    entry = {"extracted_path": str(copy), "size": 3, "sha256": compute_sha256(copy)}
    cached = {"summary": {"input_count": 1, "extracted_count": 1}, "entries": [entry]}
    assert _copies_match(cached, tmp_path, 1)
    assert not _copies_match(cached, tmp_path, 0)
    copy.write_bytes(b"two")
    assert not _copies_match(cached, tmp_path, 1)
    copy.unlink()
    assert not _copies_match(cached, tmp_path, 1)


def test_only_the_manifest_may_be_unlisted(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text("{}")
    cached = {"summary": {"input_count": 0, "extracted_count": 0}, "entries": []}
    assert _copies_match(cached, tmp_path, 0, manifest)
    (tmp_path / ".DS_Store").write_bytes(b"Bud1")
    assert _copies_match(cached, tmp_path, 0, manifest)
    folder = tmp_path / "docs"
    folder.mkdir()
    (folder / manifest.name).write_text("earlier copy")
    assert not _copies_match(cached, tmp_path, 0, manifest)
