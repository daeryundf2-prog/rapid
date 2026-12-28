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
