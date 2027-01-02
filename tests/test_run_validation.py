import os
from pathlib import Path

import pytest

from rapidtriage.core import audit
from rapidtriage.core.run_validation import (
    RUN_SUMMARY_NAME,
    RunValidationAttachmentError,
    attach_validation_diff_outputs,
)


@pytest.fixture
def run(tmp_path: Path) -> Path:
    folder = tmp_path / "run"
    folder.mkdir()
    (folder / RUN_SUMMARY_NAME).write_text('{"outputs": {}}', encoding="utf-8")
    return folder


def test_attachment_preserves_the_source_time_and_permissions(run: Path, tmp_path: Path) -> None:
    source = tmp_path / "original.json"
    source.write_bytes(b"{}")
    os.utime(source, (1700000000, 1700000000))
    source.chmod(0o400)
    result = attach_validation_diff_outputs(run, {"usn": source})
    saved = Path(result["attached_outputs"][0]["attached_path"])
    assert saved.stat().st_mtime_ns == source.stat().st_mtime_ns
    assert saved.stat().st_mode == source.stat().st_mode


@pytest.mark.parametrize("failure", ["invalid-json", "audit-write"])
def test_failed_batch_keeps_the_previous_run(run: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    first, second = tmp_path / "first.json", tmp_path / "second.json"
    first.write_text('{"status":"pass"}', encoding="utf-8")
    result = attach_validation_diff_outputs(run, {"evtx": first})

    def contents() -> dict[Path, bytes]:
        return {path: path.read_bytes() for path in run.rglob("*") if path.is_file()}

    before = contents()
    first.write_text('{"status":"failed"}', encoding="utf-8")
    second.write_text("{" if failure == "invalid-json" else "{}", encoding="utf-8")
    replace = audit.replace_path

    def publish(source: Path, target: Path) -> None:
        if str(target) == result["audit_path"]:
            raise PermissionError("busy")
        replace(source, target)

    if failure == "audit-write":
        monkeypatch.setattr(audit, "replace_path", publish)
    with pytest.raises(PermissionError if failure == "audit-write" else RunValidationAttachmentError):
        attach_validation_diff_outputs(run, {"evtx": first, "usn": second}, overwrite=True)
    assert contents() == before


def test_replacing_an_attachment_preserves_other_links(run: Path, tmp_path: Path) -> None:
    original, updated = tmp_path / "original.json", tmp_path / "updated.json"
    original.write_bytes(b"{}")
    updated.write_bytes(b'{"status":"failed"}')
    folder = run / "validation-diffs"
    folder.mkdir()
    (folder / "evtx.json").hardlink_to(original)
    attach_validation_diff_outputs(run, {"evtx": updated}, overwrite=True)
    assert original.read_bytes() == b"{}"
    assert (folder / "evtx.json").read_bytes() == updated.read_bytes()


def test_overwrite_replaces_only_the_named_result_in_the_inventory(run: Path, tmp_path: Path) -> None:
    source = tmp_path / "result.json"
    source.write_bytes(b'{"status":"pass"}')
    attach_validation_diff_outputs(run, {"usn": source, "evtx": source})
    source.write_bytes(b'{"status":"failed"}')
    result = attach_validation_diff_outputs(run, {"EVTX": source}, overwrite=True)
    inventory = result["validation_diff_attachments"]
    assert inventory["attachment_count"] == 2
    assert [(row["name"], row["source_status"]) for row in inventory["items"]] == [("usn", "pass"), ("evtx", "failed")]


@pytest.mark.parametrize("names", [("manifest",), ("validation-diff-attachments",), ("USN", "usn"), ("USN", "USN")])
def test_cli_refuses_ambiguous_diff_names_even_on_overwrite(run: Path, tmp_path: Path, names: tuple[str, ...]) -> None:
    from rapidtriage.cli import main

    args = ["run-attach-validation-diff", str(run), "--overwrite"]
    for index, name in enumerate(names):
        source = tmp_path / f"{index}.json"
        source.write_bytes(b"{}")
        args.extend(["--diff-output", f"{name}={source}"])
    with pytest.raises(SystemExit) as error:
        main(args)
    assert error.value.code == 2
    assert (run / RUN_SUMMARY_NAME).read_bytes() == b'{"outputs": {}}'


def test_rollback_can_replace_a_new_read_only_copy_on_windows(run: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "result.json"
    source.write_bytes(b'{"status":"pass"}')
    result = attach_validation_diff_outputs(run, {"usn": source})
    saved = Path(result["attached_outputs"][0]["attached_path"])
    before = saved.read_bytes()
    source.write_bytes(b'{"status":"failed"}')
    source.chmod(0o400)
    replace = audit.replace_path

    def windows_replace(staged: Path, target: Path) -> None:
        if str(target) == result["audit_path"] or (target.exists() and not target.stat().st_mode & 0o200):
            raise PermissionError("busy or read-only")
        replace(staged, target)

    monkeypatch.setattr(audit, "replace_path", windows_replace)
    with pytest.raises(PermissionError):
        attach_validation_diff_outputs(run, {"usn": source}, overwrite=True)
    assert saved.read_bytes() == before
    assert not source.stat().st_mode & 0o200
    assert not list(saved.parent.glob(".*.part"))
