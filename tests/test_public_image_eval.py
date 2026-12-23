"""Check the counting rules of the public-image comparison scripts."""

import runpy
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def load(name):
    return runpy.run_path(str(SCRIPTS / name))


evaluate = load("public-image-eval.py")
run_diff = load("public-run-diff.py")
mft_diff = load("mft-reference-diff.py")
answers = load("public-nist-leakage-answers.py")


def test_a_segment_that_differs_from_its_publisher_stops_the_run(tmp_path):
    segment = tmp_path / "image.E01"
    segment.write_bytes(b"abc")
    published = "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert evaluate["verify_segments"]([f"{segment}={published.upper()}"])[0]["sha1"] == published
    with pytest.raises(SystemExit, match="image not used"):
        evaluate["verify_segments"]([f"{segment}={'0' * 40}"])


def test_export_takes_allocated_unnamed_streams_only(tmp_path):
    body = tmp_path / "allocated.body"
    hive = "/Windows/System32/config/SYSTEM"
    body.write_text("".join(f"0|{name}|{address}|{mode}|0|0|7|0|0|0|0\n" for name, address, mode in [
        (hive, "5-128-3", "r/rrwxrwxrwx"),
        (hive + " ($FILE_NAME)", "5-48-2", "r/rrwxrwxrwx"),
        ("/Windows/System32/config/RegBack/SYSTEM", "6-128-3", "r/rrwxrwxrwx"),
        ("/Users/a|b/Desktop/x.lnk", "7-128-1", "r/rrwxrwxrwx"),
        ("/Users/a/Desktop/x.lnk:Zone.Identifier", "7-128-4", "r/rrwxrwxrwx"),
        ("/Windows/Prefetch/A.EXE-1.pf", "8-128-1", "-/rrwxrwxrwx"),
    ]), encoding="utf-8", newline="\r\n")
    assert evaluate["select_streams"](body) == [
        ("hive", hive[1:], "5-128-3", 7), ("lnk", "Users/a|b/Desktop/x.lnk", "7-128-1", 7)]


def test_rows_of_several_hives_add_up_and_unknown_reports_are_refused():
    total = {}
    for reference, rapid, matched in ((10, 8, 7), (5, 6, 5)):
        evaluate["merge"](total, {"x": evaluate["count_row"](reference, rapid, matched, 1 if matched == 7 else 0, kind=2)})
    assert total["x"] == {
        "reference": 15, "rapid": 14, "matched": 12, "field_mismatch": 1,
        "only_reference": 2, "only_rapid": 1, "classes": {"kind": 4}}
    with pytest.raises(ValueError, match="no summary"):
        evaluate["summarize"]("new-tool", {})


def test_run_comparison_keeps_duplicates_and_names_each_miss():
    reference = {("a",): [(1,), (1,)], ("b",): [(2,)], ("c",): [(3,)]}
    rapid = {("a",): [(1,)], ("b",): [(9,)], ("d",): [(4,)]}
    result = run_diff["compare"](reference, rapid, lambda kind, key: key[0])
    assert {name: result[name] for name in ("reference", "rapid", "matched", "field_mismatch", "only_reference", "only_rapid")} == {
        "reference": 4, "rapid": 3, "matched": 1, "field_mismatch": 1, "only_reference": 2, "only_rapid": 1}
    assert result["classes"] == {"only_reference:a": 1, "field_mismatch:b": 1, "only_reference:c": 1, "only_rapid:d": 1}


@pytest.mark.parametrize(("reference", "rapid", "expected"), [
    (b"data" + b"\0" * 8, b"data" + b"\0" * 8, (True, False)),
    (b"data" + b"\0" * 8, b"data" + b"old disk", (False, True)),
    (b"data" + b"\0" * 8, b"dbta" + b"old disk", (False, False)),
    (b"data", b"data\0", (False, False)),
])
def test_stale_bytes_after_the_initialized_size_are_told_from_other_differences(tmp_path, reference, rapid, expected):
    (tmp_path / "reference").write_bytes(reference)
    (tmp_path / "rapid").write_bytes(rapid)
    assert run_diff["same_bytes"](tmp_path / "reference", tmp_path / "rapid") == expected


@pytest.mark.parametrize(("in_use", "sequence", "path"), [
    (True, 4, "folder/file.txt"),
    (False, 5, "folder/file.txt"),
    (True, 5, "$OrphanFiles/file.txt"),
    (False, 6, "$OrphanFiles/file.txt"),
])
def test_a_reused_parent_record_does_not_lend_its_path(in_use, sequence, path):
    def record(name, parent, parent_sequence, **values):
        entry = {"file_name": name, "namespace": "WIN32", "parent_record_number": parent, "parent_sequence": parent_sequence}
        return {"file_name_entries": [entry], "path_candidates": [], **values}

    records = {
        5: record(".", 5, 5, in_use=True, sequence_number=5),
        40: record("folder", 5, 5, in_use=in_use, sequence_number=sequence),
        41: record("file.txt", 40, 4, in_use=False, sequence_number=9),
    }
    assert mft_diff["resolve_paths"](records)[41] == path


def test_file_size_is_the_length_of_the_unnamed_stream():
    def stream(name, **data):
        return {"attribute_type": 0x80, "name": name, "data": data}

    small = stream("", resident=True, resident_size=302)
    icon = stream("favicon", resident=False, real_size=1150)
    large = stream("", resident=False, real_size=4096)
    size = mft_diff["unnamed_data_size"]
    assert size({"attributes": [small, icon]}) == 302
    assert size({"attributes": [icon, large]}) == 4096
    assert size({"attributes": [icon]}) is None


def test_published_answers_are_graded_from_the_best_row():
    pick, near = answers["pick"], answers["near"]
    assert [pick([]), pick([False]), pick([False, True])] == ["missing", "wrong", "found"]
    assert near("2015-03-25T14:45:59.1802055+00:00", "2015-03-25T14:45:59")
    assert not near("2015-03-25T10:45:59-05:00", "2015-03-25T14:45:59")
    assert near(None, "") and not near(None, "2015-03-25T14:45:59")


def test_private_output_inside_the_repository_is_refused(capsys):
    with pytest.raises(SystemExit):
        evaluate["main"](["--image", "x", "--sector", "0", "--tools", ".", "--work", str(SCRIPTS / "out")])
    assert "outside the repository" in capsys.readouterr().err
    assert not (SCRIPTS / "out").exists()
