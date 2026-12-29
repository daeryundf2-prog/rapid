import json
import zipfile

import pytest

from rapidtriage.core.case import upsert_bookmark
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.bulk_import import recorded_event_timestamp
from rapidtriage.core.case_db.review import load_review_target_match
from rapidtriage.core.case_db.run_locator import RunLocatorIndex
from rapidtriage.core.case_db.time_analysis import (
    build_clock_skew_analysis,
    build_timezone_validation,
)
from rapidtriage.core.compare import compare_paths
from rapidtriage.core.docs import run_docs_search
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.indicators import build_indicator_summary
from rapidtriage.core.report_items import included_items
from rapidtriage.core.review_submission import review_mark_bookmarks, with_review_marks
from rapidtriage.core.rules import annotate_artifacts_payload, parse_rule_set
from rapidtriage.core.submission import build_submission_manifest
from rapidtriage.core.timeline import run_timeline
from rapidtriage.core.triage_rules.stage import limit_messages
from tests.test_case_document_identity import _documents
from tests.triage_cases import run_case
from tests.triage_cases.cloud import audit
from tests.triage_cases.messenger import sms
from tests.triage_cases.mobile import contact, record


def save(path, payload):
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def imported(root, **payloads):
    outputs = {
        key: str(save(root / f"rapidtriage-{key}.json", payload))
        for key, payload in payloads.items()
    }
    db = CaseDatabase(root / "case.db")
    db.import_run_output({"root": str(root), "outputs": outputs}, case_id="A")
    return db, outputs


def selected(root, payload, pointer, status="relevant"):
    case = {}
    upsert_bookmark(
        case,
        source_path=save(root / f"rapidtriage-{payload['command']}.json", payload),
        source_payload=payload,
        source_pointer=pointer,
        bookmark_id=None,
        tags=[],
        remove_tags=[],
        note=None,
        review_status=status,
        include_in_report=status == "relevant",
    )
    return case


def test_inventory_paths_round_trip(tmp_path):
    inventory = [
        {"path": name, "size": i}
        for i, name in enumerate(["Memo.txt", "memo.txt", "other.txt"], 1)
    ]
    db, outputs = imported(
        tmp_path, files={"command": "files", "candidates": [], "inventory": inventory}
    )
    with db.connect() as conn:
        index = RunLocatorIndex(conn, "A", outputs)
        for i in range(3):
            pointer = f"/inventory/{i}"
            assert index.resolve("files", pointer) == ("file_record", str(i + 1))
            assert index.locate("file_record", str(i + 1))["locator"] == pointer


def test_archive_member_case(tmp_path):
    with zipfile.ZipFile(tmp_path / "box.zip", "w") as archive:
        archive.writestr("Memo.txt", "FIRST invoice")
        archive.writestr("memo.txt", "SECOND invoice")
    docs = run_docs_search(tmp_path, ["invoice"])
    db, outputs = imported(tmp_path, files=run_files_scan(tmp_path), docs=docs)
    with db.connect() as conn:
        index = RunLocatorIndex(conn, "A", outputs)
        rows = conn.execute(
            "SELECT id, path FROM file_record WHERE path LIKE '%::%'"
        ).fetchall()
        assert len(rows) == 2
        for key, path in rows:
            pointer = index.locate("file_record", str(key))["locator"]
            assert docs["candidates"][int(pointer.rsplit("/", 1)[1])]["path"] == path


@pytest.mark.parametrize("exclude", [False, True])
def test_edit_does_not_move_decision(tmp_path, monkeypatch, exclude):
    from rapidtriage.core.case_db.database import review_marks

    (tmp_path / "note.txt").write_text("test")
    files = run_files_scan(tmp_path)
    db, outputs = imported(tmp_path, files=files)
    target = dict(case_id="A", target_type="file_record", target_id="1")
    start = "2026-01-01T04:00:00+00:00"
    monkeypatch.setattr(review_marks, "now_iso", lambda: start)
    db.mark_review(
        **target, status="relevant", include_in_report=True, reviewer="role-a"
    )
    monkeypatch.setattr(
        "rapidtriage.core.case.now_iso", lambda: "2026-01-02T04:00:00+00:00"
    )
    case = selected(tmp_path, files, "/candidates/0", "excluded") if exclude else {}
    monkeypatch.setattr(review_marks, "now_iso", lambda: "2026-01-03T04:00:00+00:00")
    db.mark_review(**target, reviewer="role-b", add_tags=["tag"])
    marks = review_mark_bookmarks(
        tmp_path / "case.db", "A", outputs, output_dir=tmp_path
    )
    assert marks[0]["reference"]["case_db"]["reviewer"] == "role-b"
    manifest = build_submission_manifest(
        with_review_marks(case, marks), allowed_roots=[tmp_path]
    )
    if exclude:
        assert manifest["items"] == []
    else:
        (item,) = included_items(manifest, {})
        assert (item.reviewer, item.reviewed_at) == ("role-a", start)


def test_messages_across_inputs(tmp_path):
    inputs = []
    for key in ("first", "second"):
        row = {
            "artifact_type": "mobile-message",
            "path": "chat.db",
            "details": {
                "source_table": "messages",
                "source_row_id": key,
                "message_id": key,
                "message_timestamp": "2025-03-05T00:00:00Z",
                "body": key,
            },
        }
        inputs.append(
            save(
                tmp_path / key,
                {"command": "artifacts", "kind": "mobile", "artifacts": [row]},
            )
        )
    assert len(run_timeline(root=tmp_path, artifacts_inputs=inputs)["events"]) == 2


def test_one_message_in_two_inputs(tmp_path):
    def events(*records):
        inputs = [
            save(tmp_path / f"{i}.json", {"command": "artifacts", "kind": "mail", "artifacts": [
                {"artifact_type": "email-message", "path": "a.mbox", "details": {"sent_at": "2025-03-05T00:00:00Z", **record}}
            ]})
            for i, record in enumerate(records)
        ]
        return run_timeline(root=tmp_path, artifacts_inputs=inputs)["events"]

    (event,) = events({"record_id": 7, "subject": "a"}, {"record_id": 7, "subject": "a"})
    assert event["details"]["also_in_count"] == 1
    assert len(events({"subject": "a"}, {"subject": "a"})) == 1
    assert len(events({"subject": "a"}, {"subject": "b"})) == 2


@pytest.mark.parametrize("db_decides", [True, False])
def test_report_flag_keeps_the_other_stores_verdict_and_reasons(tmp_path, db_decides):
    (tmp_path / "note.txt").write_text("text")
    files = run_files_scan(tmp_path)
    db, outputs = imported(tmp_path, files=files)
    case = {}
    target = dict(case_id="A", target_type="file_record", target_id="1")
    verdict = dict(status="relevant", tags=["keep"], note="reason")
    if db_decides:
        db.mark_review(**target, **verdict, reviewer="board")
    source = dict(source_path=tmp_path / "rapidtriage-files.json", source_payload=files, source_pointer="/candidates/0", bookmark_id=None)
    upsert_bookmark(
        case, **source, actor="file", review_status=None if db_decides else "relevant",
        tags=[] if db_decides else ["keep"], remove_tags=[], note=None if db_decides else "reason", include_in_report=True,
    )
    if not db_decides:
        db.mark_review(**target, include_in_report=True, reviewer="board")

    def submitted():
        marks = review_mark_bookmarks(tmp_path / "case.db", "A", outputs, output_dir=tmp_path)
        manifest = build_submission_manifest(with_review_marks(case, marks), allowed_roots=[tmp_path])
        (row,) = manifest["items"]
        assert row["review"]["status"] == "relevant"
        (item,) = included_items(manifest, {})
        assert item.reviewer == ("board" if db_decides else "file")
        return item

    first = submitted()
    assert first.note == "reason" and first.tags == ("keep",)
    upsert_bookmark(case, **source, actor="editor", review_status=None, tags=["edited"], remove_tags=["keep"],
                    note="edited", include_in_report=None)
    edited = submitted()
    assert edited.note == "edited" and edited.tags == ("edited",)
    upsert_bookmark(case, **source, actor="editor", review_status=None, tags=[], remove_tags=["edited"],
                    note="", include_in_report=None)
    cleared = submitted()
    assert not cleared.note and not cleared.tags


@pytest.mark.parametrize("db_first", [True, False])
def test_excluding_a_row_in_the_other_store_takes_it_out_of_the_report(tmp_path, monkeypatch, db_first):
    (tmp_path / "note.txt").write_text("text")
    files = run_files_scan(tmp_path)
    db, outputs = imported(tmp_path, files=files)
    clock = iter(f"2026-01-01T00:00:0{second}+00:00" for second in range(9))
    monkeypatch.setattr("rapidtriage.core.case.now_iso", lambda: next(clock))
    monkeypatch.setattr("rapidtriage.core.case_db.database.review_marks.now_iso", lambda: next(clock))
    case = {}

    def judge(on_board, status, include, tag):
        if on_board:
            db.mark_review(case_id="A", target_type="file_record", target_id="1", status=status, include_in_report=include, add_tags=[tag])
        else:
            upsert_bookmark(
                case, source_path=tmp_path / "rapidtriage-files.json", source_payload=files, source_pointer="/candidates/0", bookmark_id=None,
                tags=[tag], remove_tags=[], note=None, review_status=status, include_in_report=include,
            )

    judge(db_first, "relevant", True, "first")
    judge(not db_first, None, None, "second")
    marks = review_mark_bookmarks(tmp_path / "case.db", "A", outputs, output_dir=tmp_path)
    (row,) = with_review_marks(case, marks)["bookmarks"]
    assert row["review"]["include_in_report"] and sorted(row["tags"]) == ["first", "second"]

    judge(not db_first, "excluded", None, "second")
    marks = review_mark_bookmarks(tmp_path / "case.db", "A", outputs, output_dir=tmp_path)
    (row,) = with_review_marks(case, marks)["bookmarks"]
    assert (row["review"]["status"], row["review"]["include_in_report"]) == ("excluded", False)


def test_mark_without_verdict_history(tmp_path):
    (tmp_path / "note.txt").write_text("test")
    db, outputs = imported(tmp_path, files=run_files_scan(tmp_path))
    db.mark_review(
        case_id="A", target_type="file_record", target_id="1", status="relevant", include_in_report=True, reviewer="role-a"
    )
    with db.connect() as conn:
        conn.execute("UPDATE review_mark SET status_by = '', status_at = ''")
        conn.execute("DROP TABLE review_mark_history")
        conn.commit()
    marks = review_mark_bookmarks(tmp_path / "case.db", "A", outputs, output_dir=tmp_path)
    (item,) = included_items(build_submission_manifest({"bookmarks": marks}, allowed_roots=[tmp_path]), {})
    assert item.reviewer == "role-a" and item.reviewed_at == marks[0]["updated_at"]


def test_day_outside_the_clock_range_still_warns(tmp_path):
    rows = [{"artifact_type": "linux-user-profile", "details": {"password_last_changed_on": day}} for day in ("2025-03-04", "2025-03-05")]
    path = save(tmp_path / "rows", {"command": "artifacts", "artifacts": rows})
    db, _ = imported(tmp_path, timeline=run_timeline(root=tmp_path, artifacts_inputs=[path]))
    with db.connect() as conn:
        conn.execute("UPDATE event SET timestamp = '1970-01-02' WHERE timestamp = '2025-03-04'")
        clock = build_clock_skew_analysis(conn, "A")
    assert [warning["type"] for warning in clock["warnings"]] == ["timestamp-before-1980"]
    assert not clock["summary"]["earliest_timestamp"]


def test_date_is_not_a_clock_sample(tmp_path):
    rows = [
        {
            "artifact_type": "linux-user-profile",
            "details": {"password_last_changed_on": "2025-03-05"},
        },
        {
            "artifact_type": "email-message",
            "details": {"sent_at": "2025-03-05T15:00:00Z"},
        },
    ]
    path = save(tmp_path / "rows", {"command": "artifacts", "artifacts": rows})
    db, _ = imported(
        tmp_path, timeline=run_timeline(root=tmp_path, artifacts_inputs=[path])
    )
    with db.connect() as conn:
        samples = build_timezone_validation(conn, "A")["samples"]
        (date,) = [row for row in samples if row["timestamp"] == "2025-03-05"]
        assert not date["normalized_utc"]
        clock = build_clock_skew_analysis(conn, "A")["summary"]
        assert (
            clock["earliest_timestamp"]
            == clock["latest_timestamp"]
            == "2025-03-05T15:00:00+00:00"
        )


def test_archive_replacement(tmp_path):
    path = tmp_path / "box.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for folder in "AB":
            archive.writestr(f"{folder}/note.txt", "invoice first")
    docs = run_docs_search(tmp_path, ["invoice"])
    save(tmp_path / "rapidtriage-files.json", run_files_scan(tmp_path))
    case = selected(tmp_path, docs, "/results/0")
    case["bookmarks"] += selected(tmp_path, docs, "/results/1")["bookmarks"]
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("different.txt", "new")
    manifest = build_submission_manifest(case, allowed_roots=[tmp_path])
    assert len(manifest["items"]) == 2
    assert all(item.file_warning for item in included_items(manifest, {}))


def test_comparison_rechecked(tmp_path):
    left, right = tmp_path / "A.txt", tmp_path / "B.txt"
    for path in (left, right):
        path.write_text("same")
    case = selected(tmp_path, compare_paths(left, right), "/results/0")
    right.write_text("else")
    manifest = build_submission_manifest(case, allowed_roots=[tmp_path])
    (item,) = included_items(manifest, {})
    assert "변경" in item.file_warning
    from rapidtriage.core.report_sections import reviewed_pivots

    assert "비교 당시" in "\n".join(reviewed_pivots(manifest))
    assert "오른쪽" in item.file_warning
    left.write_text("new content")
    manifest = build_submission_manifest(case, allowed_roots=[tmp_path])
    check = manifest["items"][0]["reference"]["comparison_verification"]
    assert [check[side]["status"] for side in ("left", "right")] == [
        "changed",
        "changed",
    ]
    manifest = build_submission_manifest(case, allowed_roots=[left])
    assert (
        manifest["items"][0]["reference"]["comparison_verification"]["right"]["status"]
        == "unknown"
    )


def test_comparison_with_an_absent_file(tmp_path):
    left, right = tmp_path / "A.txt", tmp_path / "B.txt"
    left.write_text("only here")
    case = selected(tmp_path, compare_paths(left, right), "/results/0")
    (item,) = included_items(build_submission_manifest(case, allowed_roots=[tmp_path]), {})
    assert not item.file_warning
    right.write_text("now here")
    (item,) = included_items(build_submission_manifest(case, allowed_roots=[tmp_path]), {})
    assert "오른쪽 파일 변경 감지" in item.file_warning


@pytest.mark.parametrize("limit", [1, 2])
def test_multiple_sources(tmp_path, limit):
    rows = []
    for name in ("one.txt", "two.txt"):
        path = tmp_path / name
        path.write_text("https://demo.example/q")
        rows.append(
            {
                "path": str(path),
                "details": {"path": str(path), "body": path.read_text()},
            }
        )
    out = save(tmp_path / "rows.json", {"command": "artifacts", "artifacts": rows})
    payload = build_indicator_summary(
        {"outputs": {"artifacts_mobile": str(out)}}, max_sources_per_indicator=limit
    )
    case = selected(tmp_path, payload, "/indicators/0")
    manifest = build_submission_manifest(case, allowed_roots=[tmp_path])
    (item,) = manifest["items"]
    assert not manifest["skipped"]
    assert item["reference"]["indicator_sources"] == {
        "listed_file_count": limit,
        "truncated": limit == 1,
    }
    (shown,) = included_items(manifest, {})
    assert any(name == "지표의 출처" for name, _ in shown.details)


def test_indicator_path_told_by_the_record(tmp_path):
    source = tmp_path / "Security.evtx"
    source.write_text("evidence")
    details = {"process": {"path": "C:/Users/Public/a.exe", "url": "https://demo.example/q"}}
    payload = indicators(tmp_path, [{"path": str(source), "details": details}])
    case = selected(tmp_path, payload, "/indicators/0")
    (item,) = build_submission_manifest(case, allowed_roots=[tmp_path])["items"]
    assert item["evidence"]["name"] == source.name


@pytest.mark.parametrize(
    "times", [("2025-02-01",) * 50, ("2025-02-01T09:00Z", "2025-02-01T09:10")]
)
def test_upload_requires_comparable_times(times):
    rows = [
        audit("FileUploaded", at, object_id=str(i), size=300_000_000)
        for i, at in enumerate(times)
    ]
    hits, _, summary = run_case({"rows": rows}, "cloud.bulk_upload")
    assert not summary["rule_errors"]
    assert not hits


def test_distinct_downloads(tmp_path):
    rows = [
        {
            "artifact_type": "browser-download",
            "path": "History",
            "details": {
                "source_table": "downloads",
                "source_row_id": key,
                "target_path": "C:/Downloads/invoice.pdf",
                "started_at": "2025-03-05T00:00:00Z",
                "source_url": f"https://{key}.example/invoice.pdf",
            },
        }
        for key in ("first", "second")
    ]
    path = save(
        tmp_path / "rows",
        {"command": "artifacts", "kind": "browser", "artifacts": rows},
    )
    assert len(run_timeline(root=tmp_path, artifacts_inputs=[path])["events"]) == 2


def test_document_only_paths(tmp_path):
    rows = []
    for folder in ("a", "b"):
        path = tmp_path / folder / "invoice.txt"
        path.parent.mkdir()
        path.write_text(folder + " invoice")
        rows.append({"path": str(path), "kind": "txt"})
    db, _ = imported(tmp_path, docs={"command": "docs", "candidates": rows})
    with db.connect() as conn:
        for i, row in enumerate(rows, 1):
            match = load_review_target_match(
                conn, "A", target_type="indexed_document", target_id=str(i)
            )
            assert match["path"] == match["metadata"]["source_path"] == row["path"]


@pytest.mark.parametrize(
    ("word", "term"),
    [("Großmaß", "GROSSMASS"), ("Weißstraße", "WEISSSTRASSE"), ("Hauptstraße", "sse")],
)
def test_folded_substrings(tmp_path, word, term):
    db = _documents(tmp_path, word)
    assert db.search_case(case_id="A", sources=["documents"], keywords=[term])[
        "matches"
    ]


@pytest.mark.parametrize("zone", ["UTC", "+09:00"])
def test_file_day_precision(tmp_path, zone):
    files = save(
        tmp_path / "files",
        {
            "command": "files",
            "candidates": [
                {"path": "X", "fs_modified_at": "2025-03-05", "fs_timezone": zone}
            ],
        },
    )
    docs = save(
        tmp_path / "docs",
        {"command": "docs", "results": [{"path": "X", "matched_keywords": ["abc"]}]},
    )
    events = run_timeline(root=tmp_path, files_inputs=[files], docs_inputs=[docs])[
        "events"
    ]
    assert [recorded_event_timestamp(event) for event in events] == ["2025-03-05"] * 2


def indicators(root, rows, **options):
    path = save(root / "out.json", {"command": "artifacts", "artifacts": rows})
    return build_indicator_summary(
        {"outputs": {"artifacts_mobile": str(path)}}, **options
    )


@pytest.mark.parametrize("field", ["", "path", "source_path"])
def test_nested_indicator_source(tmp_path, field):
    path = tmp_path / "note.txt"
    path.write_text("https://demo.example/q")
    details = {"body": path.read_text()}
    if field:
        details[field] = str(path)
    payload = indicators(
        tmp_path,
        [{"artifact_type": "mobile-message", "path": str(path), "details": details}],
    )
    case = selected(tmp_path, payload, "/indicators/0")
    assert case["bookmarks"][0]["snapshot"]["path"] == str(path)
    assert (
        build_submission_manifest(case, allowed_roots=[tmp_path])["summary"][
            "hashed_item_count"
        ]
        == 1
    )


@pytest.mark.parametrize("stream", [False, True])
def test_feed_url_case(tmp_path, stream):
    feed = save(
        tmp_path / "feed.json",
        [{"type": "url", "value": "https://demo.example/case?id=a"}],
    )
    values = [
        "https://demo.example/Case?Id=A",
        "https://demo.example/case?id=A",
        "https://DEMO.example/case?id=a",
    ]
    rows = [{"details": {"body": v}} for v in values]
    data = indicators(
        tmp_path,
        rows,
        ti_feeds=[feed],
        streamed_outputs=["artifacts_mobile"] if stream else [],
    )
    assert {
        row["value"]: row.get("ti_enrichment", {}).get("matched_on")
        for row in data["indicators"]
        if row["type"] == "url"
    } == dict(zip(values, ["url-letter-case", "url-letter-case", "exact"], strict=True))


@pytest.mark.parametrize(
    ("key", "address"),
    [
        ("ipv6", "2001:db8::a"),
        ("remote_address", "[2001:db8::a]:443"),
        ("client_ip", "[2001:db8::a]:443"),
    ],
)
def test_address_field(tmp_path, key, address):
    rows = indicators(tmp_path, [{"details": {key: address}}])["indicators"]
    assert [(row["type"], row["value"]) for row in rows] == [("ip", "2001:db8::a")]


@pytest.mark.parametrize(
    ("details", "condition", "match"),
    [
        (
            {"sent_at": "2025-03-05T00:00:00", "sent_at_timezone": "local-unknown"},
            {"date_on": "2025-03-05"},
            False,
        ),
        (
            {"password_last_changed_on": "2025-03-05"},
            {"date_before": "2025-03-05T00:01:00Z"},
            False,
        ),
        ({"password_last_changed_on": "2025-03-05"}, {"date_before": "2025-03-05"}, True),
        ({"sent_at": "2025-03-05T09:00:00Z"}, {"date_before": "2025-03-05"}, False),
        *[
            (
                {"sent_at": f"2025-03-05T00:00:00.000000{digit}Z"},
                dict.fromkeys(
                    ["date_before", "date_after"], "2025-03-05T00:00:00.0000002Z"
                ),
                digit == 2,
            )
            for digit in (1, 2, 3)
        ],
    ],
)
def test_rule_time_precision(tmp_path, details, condition, match):
    rules = parse_rule_set(
        tmp_path / "rule.json", json.dumps({"rules": [{"id": "date", **condition}]})
    )
    row = {
        "artifact_type": "email-message"
        if "sent_at" in details
        else "linux-user-profile",
        "details": details,
    }
    payload = {"command": "artifacts", "artifacts": [row]}
    source = save(tmp_path / "rows", payload)
    annotate_artifacts_payload(payload, rules)
    (event,) = run_timeline(root=tmp_path, artifacts_inputs=[source], rule_set=rules)[
        "events"
    ]
    assert [
        bool(item.get("matched_rules")) for item in (payload["artifacts"][0], event)
    ] == [match, match]


def flags(rule, rows):
    found, _, summary = run_case({"rows": rows}, rule)
    assert not summary["rule_errors"]
    return {i for _, i in found}


@pytest.mark.parametrize(("action", "threshold"), [("Upload", 50), ("Download", 100)])
def test_unknown_actor(action, threshold):
    rows = [
        audit(f"File{action}ed", "2025-03-05T09:00:00Z", actor="", object_id=str(i))
        for i in range(threshold)
    ]
    for i, row in enumerate(rows):
        row["row"]["path"] = ("a" if i % 2 else "b") + "/audit.json"
    rule = "cloud.bulk_" + action.lower()
    found, _, summary = run_case({"rows": rows}, rule)
    assert not found and not summary["rule_errors"]
    assert summary["rule_limits"][rule]["unknown_account_rows"] == threshold
    assert any(f"{threshold}행" in line for line in limit_messages(summary))


@pytest.mark.parametrize("rule", ["cloud.bulk_upload", "cloud.bulk_download"])
def test_one_export_without_actors_is_still_counted(rule):
    action = "Upload" if rule.endswith("upload") else "Download"
    rows = [
        audit(f"File{action}ed", "2025-03-05T09:00:00Z", actor="", object_id=str(i))
        for i in range(100)
    ]
    assert flags(rule, rows) == set(range(100))


@pytest.mark.parametrize(
    ("shared", "deleted"),
    [
        ({"object_id": "https://t.example/Docs/A.docx"}, {"object_id": "https://t.example/docs/a.docx"}),
        ({"file_id": "X1", "file_name": "a.txt"}, {"file_name": "a.txt"}),
        ({"item_path": "/a/b.txt", "item_id": "1"}, {"item_path": "/a/b.txt", "item_id": "2"}),
    ],
)
def test_same_item_named_differently(shared, deleted):
    rows = [
        audit("FileDownloaded", "2025-03-05T09:00:00Z", **shared),
        audit("FileDeleted", "2025-03-05T09:05:00Z", **deleted),
    ]
    assert flags("cloud.delete_after_share", rows) == {1}


def test_name_only_upload_disclosed():
    rows = [audit("FileUploaded", "2025-03-05T09:00:00Z", file_name="report.pdf")]
    _, _, summary = run_case({"rows": rows}, "cloud.bulk_upload")
    assert summary["rule_limits"]["cloud.bulk_upload"]["name_only_rows"] == 1
    assert any("파일명" in line and "1행" in line for line in limit_messages(summary))


def test_distinct_upload_ids():
    rows = [
        audit(
            "FileUploaded",
            "2025-03-05T09:00:00Z",
            file_name="report.pdf",
            file_id=key,
            size=300_000_000,
        )
        for key in "AB"
    ]
    assert flags("cloud.bulk_upload", rows) == {0, 1}


@pytest.mark.parametrize("key", ["file_id", "object_id"])
def test_distinct_delete_ids(key):
    rows = [
        audit(
            "FileDownloaded",
            "2025-03-05T09:00:00Z",
            file_name="report.pdf",
            **{key: "refA"},
        ),
        audit(
            "FileDeleted",
            "2025-03-05T09:05:00Z",
            file_name="report.pdf",
            **{key: "refa"},
        ),
    ]
    assert not flags("cloud.delete_after_share", rows)


def test_message_deletion():
    assert flags(
        "messenger.deleted_recovered",
        [sms("2025-03-05T12:00:00Z", wal_origin=False, is_deleted=True)],
    ) == {0}


def test_equal_message_ids():
    rows = [sms(f"2025-03-05T{hour}:00:00Z", message_id=101) for hour in (12, 11)]
    for order in (rows, rows[::-1]):
        rule = "messenger.time_regression"
        found, _, summary = run_case({"rows": order}, rule)
        assert not found and not summary["rule_errors"]
        assert summary["rule_limits"][rule]["conflicting_message_ids"] == 1
        assert any("사본" in line and "1건" in line for line in limit_messages(summary))


def test_copies_that_all_precede_the_earlier_message():
    rows = [sms("2025-03-05T19:00:00Z", message_id=1)] + [
        sms(f"2025-03-05T09:00:0{second}Z", message_id=2) for second in (0, 1)
    ]
    assert flags("messenger.time_regression", rows) == {1, 2}


@pytest.mark.parametrize(
    ("saved", "called"),
    [("(202) 555-0101", "+1 202 555 0101"), ("+44 (0)20 7946 0123", "02079460123"), ("010-1234-5678", "+82 10 1234 5678")],
)
def test_contact_without_country_code(saved, called):
    rows = [contact(saved)] + [record("mobile-message", sender=called) for _ in range(5)]
    assert not flags("mobile.call_to_unsaved_number", rows)


def test_contact_country_code():
    rows = [contact("+1 202 555 0101")] + [
        record("mobile-message", sender="+44 20 2555 0101") for _ in range(5)
    ]
    assert flags("mobile.call_to_unsaved_number", rows) == set(range(1, 6))


def test_bundle_member_paths(tmp_path):
    from rapidtriage.core.bundle import build_submission_bundle

    path = tmp_path / "box.zip"
    with zipfile.ZipFile(path, "w") as archive:
        for folder in "AB":
            archive.writestr(f"{folder}/note.txt", "invoice first")
    docs = run_docs_search(tmp_path, ["invoice"])
    save(tmp_path / "rapidtriage-files.json", run_files_scan(tmp_path))
    case = selected(tmp_path, docs, "/results/0")
    case["bookmarks"] += selected(tmp_path, docs, "/results/1")["bookmarks"]
    folder = tmp_path / "bundle"
    build_submission_bundle(
        case_json=save(tmp_path / "case.json", case),
        case_payload=case,
        output_dir=folder,
        allowed_roots=[tmp_path],
    )
    html = (folder / "rapidtriage-reviewer.html").read_text()
    assert all(f"{label}/note.txt" in html for label in "AB")
    for name, key in [
        ("selected-evidence", "items"),
        ("court-exhibit-index", "exhibits"),
    ]:
        rows = json.loads((folder / f"rapidtriage-{name}.json").read_text())[key]
        assert {row["path"] for row in rows} == {str(path)}
        assert {row["item_path"] for row in rows} == {
            f"{path}::{label}/note.txt" for label in "AB"
        }
