"""What an audit receipt says about an input folder its inventory did not cover."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from rapidtriage.core import audit
from rapidtriage.core.docs import write_result


def _tree(root: Path) -> Path:
    for name in ("a", "b", "c"):
        (root / name).mkdir(parents=True)
        (root / name / "file.txt").write_text(name, encoding="utf-8")
    return root


def test_inventory_cut_by_the_folder_limit_says_so(tmp_path: Path) -> None:
    root = _tree(tmp_path / "evidence")

    cut = audit.build_input_root_record(root, max_dirs=2)
    whole = audit.build_input_root_record(root, max_dirs=4)

    assert (cut["file_count"], cut["inventory_truncated"]) == (1, True)
    assert (whole["file_count"], whole["inventory_truncated"]) == (3, False)


def test_inventory_counts_what_it_could_not_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _tree(tmp_path / "evidence")
    listing = Path.iterdir

    def refuse_b(self: Path):
        if self.name == "b":
            raise PermissionError(13, "denied", str(self))
        return listing(self)

    monkeypatch.setattr(Path, "iterdir", refuse_b)

    record = audit.build_input_root_record(root)

    assert record["file_count"] == 2
    assert record["inventory_unreadable_count"] == 1


def test_inventory_digest_tells_names_apart_that_are_not_valid_unicode(tmp_path: Path) -> None:
    digests = set()
    for index, name in enumerate(("doc\ud800.txt", "doc\ud801.txt")):
        root = tmp_path / str(index)
        root.mkdir()
        try:
            (root / name).write_bytes(b"x")
        except (OSError, UnicodeEncodeError):
            pytest.skip("this file system refuses names with a lone surrogate")
        os.utime(root / name, (1_700_000_000, 1_700_000_000))
        digests.add(audit.build_input_root_record(root)["inventory_sha256"])

    assert len(digests) == 2


def test_receipt_and_result_files_hold_a_name_that_is_not_valid_unicode(tmp_path: Path) -> None:
    path = str(tmp_path / "doc\ud800.txt")
    receipt = tmp_path / "x.audit.json"
    result = tmp_path / "x.json"

    audit.write_audit_record(receipt, command="x", options={"path": path})
    write_result({"path": path}, result)

    assert json.loads(receipt.read_text(encoding="utf-8"))["provenance"]["options"]["path"] == path
    assert json.loads(result.read_text(encoding="utf-8")) == {"path": path}


def test_inventory_leaves_out_files_a_link_reaches_outside_the_evidence(tmp_path: Path) -> None:
    root = _tree(tmp_path / "evidence")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "other.txt").write_text("other", encoding="utf-8")
    plain = audit.build_input_root_record(root)
    try:
        (root / "out").symlink_to(outside, target_is_directory=True)
        (root / "in").symlink_to(root / "a", target_is_directory=True)
    except OSError:
        pytest.skip("links cannot be created here")

    linked = audit.build_input_root_record(root)

    assert "inventory_outside_link_count" not in plain
    # WHY: the evidence file below "in" is the one below "a"; this expected 4 when it was counted twice.
    assert (plain["file_count"], linked["file_count"], linked["inventory_outside_link_count"]) == (3, 3, 1)
    assert linked["inventory_inside_link_count"] == 1
    (outside / "other.txt").write_text("changed later", encoding="utf-8")
    assert audit.build_input_root_record(root)["inventory_sha256"] == linked["inventory_sha256"]


def test_linked_folders_and_files_are_counted_once(tmp_path: Path) -> None:
    root = _tree(tmp_path / "evidence")
    plain = audit.build_input_root_record(root)
    try:
        for folder in ("a", "b"):
            for number in range(3):
                (root / folder / f"up{number}").symlink_to(root, target_is_directory=True)
        file = next(path for path in root.rglob("*") if path.is_file() and not path.is_symlink())
        (root / "same.txt").symlink_to(file)
    except OSError:
        pytest.skip("links cannot be created here")

    linked = audit.build_input_root_record(root)

    assert [linked[key] for key in ("file_count", "total_size", "inventory_truncated")] == [plain["file_count"], plain["total_size"], False]
    assert linked["inventory_inside_link_count"] == 7
    assert linked["inventory_sha256"] != plain["inventory_sha256"]


def _set_reparse_tag(folder: Path, tag: int) -> None:
    """Give an empty folder or a file a reparse tag with a payload of its owner, as a cloud client or WSL does (MS-FSCC 2.1.2.1)."""
    import ctypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = ctypes.c_void_p
    handle = kernel.CreateFileW(str(folder), 0x40000000, 7, None, 3, 0x02200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    data = b"payload!"
    buffer = tag.to_bytes(4, "little") + len(data).to_bytes(2, "little") + b"\0\0" + data
    done = kernel.DeviceIoControl(ctypes.c_void_p(handle), 0x900A4, buffer, len(buffer), None, 0, ctypes.byref(ctypes.c_ulong()), None)
    error = ctypes.get_last_error()
    kernel.CloseHandle(ctypes.c_void_p(handle))
    if not done:
        pytest.skip(f"this file system refuses the reparse tag (error {error})")


@pytest.mark.skipif(os.name != "nt", reason="reparse tags exist on Windows only")
def test_a_cloud_folder_and_an_unnamed_link_do_not_end_the_inventory(tmp_path: Path) -> None:
    root = _tree(tmp_path / "evidence")
    cloud, placeholder, unnamed = root / "OneDrive", root / "OneDrive" / "report.docx", root / "from-wsl"
    cloud.mkdir()
    _set_reparse_tag(cloud, 0x9000601A)
    placeholder.write_bytes(b"cloud")
    _set_reparse_tag(placeholder, 0x9000601A)
    unnamed.mkdir()
    _set_reparse_tag(unnamed, 0xA000001D)

    record = audit.build_input_root_record(root)

    assert (record["file_count"], record["inventory_unreadable_count"]) == (4, 1)
    assert "inventory_inside_link_count" not in record
