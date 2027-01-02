"""Case memory over the action API (docs/ai-action-api.md, "케이스 메모").

Notes are written into the run's case DB with the cited rows' locator, digest and verdict;
facts need a row, an entry is superseded or withdrawn (never deleted), the brief stays the same
text while nothing changes, a re-marked cited row shows up as stale, a mark can carry its
decision in the same transaction, ``verify`` re-reads the rows, the case report can append the
notes, and a workspace case merges its linked runs' notes.
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

try:
    from fastapi.testclient import TestClient

    from rapidtriage.api.app import create_app
    from rapidtriage.core.case_db import CaseDatabase, CaseDatabaseError
    from rapidtriage.core.case_db.case_memory import (
        MemoryDraft,
        MemorySource,
        estimate_tokens,
        write_entries,
    )
    from rapidtriage.core.case_db.run_locator import canonical_run_case
    from rapidtriage.core.jobs import UNCONFINED_IMPORT_MESSAGE, RunJobStore
    from tests.test_rapidtriage_api import api_test_client
    from tests.test_rapidtriage_run import build_run_fixture

    HAS_FASTAPI = True
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

FACT_NEEDS_ROW = "사실(fact)에는 근거 행이 하나 이상 필요합니다."


def _start_run(client, base: Path, name: str) -> str:
    root = base / f"{name}-root"
    root.mkdir()
    build_run_fixture(root)
    response = client.post(
        "/api/runs",
        json={"root": str(root), "mode": "fraud", "output_dir": str(base / f"{name}-out"), "read_only": True, "wait": True},
    )
    assert response.status_code == 202, response.text
    return response.json()["run_id"]


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class CaseMemoryApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.temp.name)
        cls.store = RunJobStore()
        cls.client = api_test_client(cls.store, case_db_roots=[cls.temp.name])
        cls.run_id = _start_run(cls.client, cls.base, "a")
        cls.events = cls.client.get(f"/api/runs/{cls.run_id}/timeline?limit=1000").json()["events"]
        assert len(cls.events) >= 12, "fixture timeline needs rows"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.client.close()
        cls.temp.cleanup()

    def row(self, index: int) -> dict[str, str]:
        return {"collection": "timeline", "locator": f"/events/{index}"}

    def write(self, *entries: dict, run_id: str | None = None, client=None, **body):
        return (client or self.client).post(f"/api/runs/{run_id or self.run_id}/memory", json={"entries": list(entries), **body})

    def written(self, *entries: dict, **body) -> list[dict]:
        response = self.write(*entries, **body)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["entries"]

    def database(self, run_id: str | None = None) -> tuple[Path, str]:
        job = self.store.get(run_id or self.run_id)
        return canonical_run_case(job.summary, run_id or self.run_id)

    def query(self, sql: str, params: tuple = (), run_id: str | None = None) -> list[tuple]:
        path, _ = self.database(run_id)
        with closing(sqlite3.connect(path)) as connection:
            return [tuple(row) for row in connection.execute(sql, params)]

    def test_fact_records_locator_digest_event_type_and_verdict(self) -> None:
        (entry,) = self.written(
            {"kind": "fact", "text": "E: 드라이브 LNK 대상 파일 생성 흔적", "sources": [self.row(1)]},
            actor={"kind": "agent", "name": "triage-bot"},
        )
        self.assertRegex(entry["citation_id"], r"-MEM-\d+$")
        self.assertEqual((entry["kind"], entry["claim_level"], entry["state"]), ("fact", "observed", "active"))
        self.assertEqual((entry["author"], entry["author_kind"]), ("agent:triage-bot", "agent"))
        (source,) = entry["sources"]
        self.assertEqual(source["locator"], "/events/1")
        self.assertEqual(len(source["row_sha256"]), 64)
        self.assertEqual(source["event_type"], self.events[1].get("event_type") or "")
        self.assertEqual((source["verdict_status"], source["verdict_version"]), ("unreviewed", 0))
        audit = self.query("SELECT actor, params_json FROM audit_event WHERE action = 'memory.created' AND target_id = ?", (entry["citation_id"],))
        self.assertEqual(audit[0][0], "agent:triage-bot")
        self.assertEqual(json.loads(audit[0][1])["text"], "E: 드라이브 LNK 대상 파일 생성 흔적")

    def test_refusals_match_the_rules_and_the_mark(self) -> None:
        no_row = self.write({"kind": "fact", "text": "근거 없는 사실"})
        self.assertEqual((no_row.status_code, no_row.json()["detail"]), (422, FACT_NEEDS_ROW))
        self.assertEqual(self.write({"kind": "open_item", "text": "브라우저 기록 확인"}).status_code, 200)
        self.assertEqual(self.write({"kind": "hypothesis", "text": "반출 의심 후보"}).status_code, 200)
        judged = self.write({"kind": "fact", "text": "해석", "claim_level": "analyst-judgement", "sources": [self.row(2)]})
        self.assertEqual(judged.status_code, 422)
        self.assertIn("observed 또는 heuristic", judged.json()["detail"])
        missing = self.row(999999)
        memory = self.write({"kind": "fact", "text": "없는 행", "sources": [missing]})
        mark = self.client.post(
            f"/api/runs/{self.run_id}/actions/mark", json={"selection": {"rows": [missing]}, "mark": {"status": "relevant"}}
        )
        self.assertEqual((memory.status_code, memory.json()["detail"]), (mark.status_code, mark.json()["detail"]))
        self.assertIn("로케이터", memory.json()["detail"])

    def test_supersede_closes_the_old_entry_with_two_events_and_two_audit_rows(self) -> None:
        (old,) = self.written({"kind": "fact", "text": "14:09 열람", "sources": [self.row(3)]})
        (new,) = self.written(
            {"kind": "fact", "text": "14:09는 대상 파일 생성 시각(열람 아님)", "sources": [self.row(3)], "supersedes": old["citation_id"]}
        )
        got = self.client.get(f"/api/runs/{self.run_id}/memory/{old['citation_id']}?verify=false").json()
        self.assertEqual((got["state"], got["superseded_by"]), ("superseded", new["citation_id"]))
        self.assertEqual([event["action"] for event in got["events"]], ["created", "superseded"])
        new_got = self.client.get(f"/api/runs/{self.run_id}/memory/{new['citation_id']}?verify=false").json()
        self.assertEqual(new_got["supersedes"], old["citation_id"])
        actions = self.query(
            "SELECT action FROM audit_event WHERE target_type = 'case_memory_entry' AND target_id IN (?, ?) ORDER BY id",
            (old["citation_id"], new["citation_id"]),
        )
        self.assertEqual([row[0] for row in actions], ["memory.created", "memory.created", "memory.superseded"])
        events = self.query(
            "SELECT action FROM case_memory_event ev JOIN case_memory_entry en ON en.id = ev.entry_id "
            "WHERE en.citation_id = ? OR en.citation_id = ?",
            (old["citation_id"], new["citation_id"]),
        )
        self.assertEqual(sorted(row[0] for row in events), ["created", "created", "superseded"])
        again = self.write({"kind": "fact", "text": "다시 대체", "sources": [self.row(3)], "supersedes": old["citation_id"]})
        self.assertEqual(again.status_code, 409, again.text)

    def test_withdraw_needs_a_reason_leaves_the_brief_and_cannot_close_twice(self) -> None:
        (entry,) = self.written({"kind": "decision", "text": "Logitech 수신기는 표시하지 않는다", "sources": [self.row(4)]})
        url = f"/api/runs/{self.run_id}/memory/{entry['citation_id']}/withdraw"
        no_reason = self.client.post(url, json={"reason": "  "})
        self.assertEqual((no_reason.status_code, no_reason.json()["detail"]), (422, "철회 사유(reason)를 입력하세요."))
        before = self.client.get(f"/api/runs/{self.run_id}/memory/brief").json()
        withdrawn = self.client.post(url, json={"reason": "잘못 적음", "actor": {"kind": "human", "name": "kim"}})
        self.assertEqual(withdrawn.status_code, 200, withdrawn.text)
        self.assertEqual((withdrawn.json()["state"], withdrawn.json()["close_reason"]), ("withdrawn", "잘못 적음"))
        brief = self.client.get(f"/api/runs/{self.run_id}/memory/brief").json()
        self.assertNotIn(entry["citation_id"], brief["entries"])
        self.assertNotIn(entry["citation_id"], brief["text"])
        self.assertEqual(brief["counts"]["withdrawn"], before["counts"]["withdrawn"] + 1)
        self.assertEqual(self.client.post(url, json={"reason": "다시"}).status_code, 409)
        superseding = self.write({"kind": "decision", "text": "x", "supersedes": entry["citation_id"]})
        self.assertEqual(superseding.status_code, 409)
        self.assertEqual(self.query("SELECT state FROM case_memory_entry WHERE citation_id = ?", (entry["citation_id"],)), [("withdrawn",)])

    def test_open_item_done_and_reopen(self) -> None:
        (item,) = self.written({"kind": "open_item", "text": "Samsung 장치 파일 열람 흔적 확인"})
        base = f"/api/runs/{self.run_id}/memory/{item['citation_id']}"
        self.assertEqual(self.client.post(f"{base}/reopen", json={}).status_code, 409)
        done = self.client.post(f"{base}/done", json={"note": "흔적 없음"})
        self.assertEqual((done.status_code, done.json()["state"]), (200, "done"))
        self.assertEqual(self.client.post(f"{base}/reopen", json={}).json()["state"], "active")
        (fact,) = self.written({"kind": "fact", "text": "x", "sources": [self.row(5)]})
        self.assertEqual(self.client.post(f"/api/runs/{self.run_id}/memory/{fact['citation_id']}/done", json={}).status_code, 422)

    def test_actor_follows_the_mark_rules(self) -> None:
        open_item = {"kind": "open_item", "text": "작성자 확인"}
        at_sign = self.write(open_item, actor={"kind": "agent", "name": "bot@lee"})
        self.assertEqual(at_sign.status_code, 422)
        self.assertIn("@", at_sign.json()["detail"])
        spoof = self.write(open_item, actor={"kind": "human", "name": "agent:bot"})
        self.assertEqual(spoof.status_code, 422)
        with tempfile.TemporaryDirectory() as temp, mock.patch.dict(os.environ):
            for key in ("RAPIDTRIAGE_REVIEWER", "RAPIDTRIAGE_AUTH_TOKEN", "RAPIDTRIAGE_DISABLE_AUTH"):
                os.environ.pop(key, None)
            tokens = Path(temp) / "tokens"
            tokens.write_text("kim=tok-kim-0123456789abcdef0123\nagent:night=tok-agent-0123456789abcdef01\n", encoding="utf-8")
            tokens.chmod(0o600)
            app = create_app(self.store, tokens_file=tokens, case_db_roots=[self.temp.name])
            with TestClient(app, headers={"X-RapidTriage-Token": "tok-kim-0123456789abcdef0123"}) as kim:
                person = self.write(open_item, client=kim, actor={"kind": "agent", "name": "triage-bot"})
                self.assertEqual(person.json()["entries"][0]["author"], "agent:triage-bot@kim")
                human = self.write(open_item, client=kim, actor={"kind": "human", "name": "lee"})
                self.assertEqual((human.json()["entries"][0]["author"], human.json()["entries"][0]["author_kind"]), ("kim", "human"))
            with TestClient(app, headers={"X-RapidTriage-Token": "tok-agent-0123456789abcdef01"}) as agent:
                token = self.write(open_item, client=agent, actor={"kind": "human", "name": "kim"})
                self.assertEqual(token.json()["entries"][0]["author"], "agent:night")

    def test_size_limits(self) -> None:
        too_many = self.write(*[{"kind": "open_item", "text": f"항목 {n}"} for n in range(51)])
        self.assertEqual((too_many.status_code, too_many.json()["detail"]), (422, "한 번에 쓸 수 있는 메모는 최대 50건입니다(지금 51건)."))
        too_long = self.write({"kind": "open_item", "text": "가" * 1001})
        self.assertEqual(too_long.status_code, 422)
        self.assertIn("1,000자 이하", too_long.json()["detail"])
        self.assertEqual(self.write({"kind": "open_item", "text": "가" * 1000}).status_code, 200)
        rows = [self.row(0)] * 201
        self.assertEqual(self.write({"kind": "fact", "text": "x", "sources": rows}).status_code, 422)
        self.assertEqual(self.query("SELECT COUNT(*) FROM case_memory_entry WHERE text = ?", ("가" * 1001,)), [(0,)])

    def test_brief_fits_the_budget_and_orders_open_items_first(self) -> None:
        run_id = _start_run(self.client, self.base, "brief")
        kinds = ("fact", "decision", "open_item", "hypothesis")
        for batch in range(6):
            entries = [
                {"kind": kinds[n % 4], "text": f"{batch}-{n} " + "브라우저 반출 정황 확인 메모 " * 6,
                 **({"sources": [self.row(n % 10)]} if kinds[n % 4] == "fact" else {})}
                for n in range(50)
            ]
            self.assertEqual(self.write(*entries, run_id=run_id).status_code, 200)
        for budget in (500, 2000, 4000):
            with self.subTest(budget=budget):
                brief = self.client.get(f"/api/runs/{run_id}/memory/brief?budget_tokens={budget}").json()
                self.assertLessEqual(estimate_tokens(brief["text"]), budget)
                self.assertEqual(brief["estimated_tokens"], estimate_tokens(brief["text"]))
                self.assertEqual(len(brief["entries"]) + brief["omitted_count"], 300)
                self.assertGreater(brief["omitted_count"], 0)
                text = brief["text"]
                positions = [text.find(title) for title in ("## 남은 일", "## 결정", "## 메모상 사실")]
                present = [position for position in positions if position >= 0]
                self.assertEqual(present, sorted(present))
                self.assertGreaterEqual(positions[0], 0)
        self.assertEqual(self.client.get(f"/api/runs/{run_id}/memory/brief?budget_tokens=4001").status_code, 422)

    def test_brief_is_byte_stable_until_a_write_and_since_gives_only_changes(self) -> None:
        run_id = _start_run(self.client, self.base, "stable")
        self.write({"kind": "open_item", "text": "USB 장치 정리"}, run_id=run_id)
        first = self.client.get(f"/api/runs/{run_id}/memory/brief").json()
        second = self.client.get(f"/api/runs/{run_id}/memory/brief").json()
        self.assertEqual((first["brief_id"], first["text"].encode()), (second["brief_id"], second["text"].encode()))
        unchanged = self.client.get(f"/api/runs/{run_id}/memory/brief?since={first['brief_id']}").json()
        self.assertEqual((unchanged["unchanged"], unchanged["changes_since"], unchanged["text"]), (True, [], ""))
        (added,) = self.write({"kind": "decision", "text": "Samsung은 보류"}, run_id=run_id).json()["entries"]
        third = self.client.get(f"/api/runs/{run_id}/memory/brief").json()
        self.assertNotEqual(third["brief_id"], first["brief_id"])
        self.assertIn(added["citation_id"], third["text"])
        changes = self.client.get(f"/api/runs/{run_id}/memory/brief?since={first['brief_id']}").json()
        self.assertFalse(changes["unchanged"])
        self.assertEqual([(c["citation_id"], c["action"]) for c in changes["changes_since"]], [(added["citation_id"], "created")])
        self.assertIn("변경 알림", changes["text"])
        self.assertEqual(self.client.get(f"/api/runs/{run_id}/memory/brief?since=nope").status_code, 422)
        # WHY: superscript, Arabic-Indic and over-long numbers pass str.isdigit(); they once crashed (500) or read as another SQLite watermark.
        for since in ("mb-²-1-zz", "mb-٣-1-zz", "mb-99999999999999999999999-1-zz"):
            with self.subTest(since=since):
                response = self.client.get(f"/api/runs/{run_id}/memory/brief", params={"since": since})
                self.assertEqual((response.status_code, response.json()["detail"]), (422, "since에는 이전 브리프의 brief_id를 보내세요."))

    def test_text_rules_keep_windows_line_ends_and_refuse_hidden_or_reordering_text(self) -> None:
        (entry,) = self.written({"kind": "decision", "text": "첫 줄\r\n둘째 줄"})
        self.assertEqual(entry["text"], "첫 줄\n둘째 줄")
        for body, detail in (
            ({"text": "\u200b\u200d \u2060"}, "메모 본문(text)을 입력하세요."),
            ({"text": "파일명 \u202excod.exe"}, "글자 방향 제어 문자"),
            ({"text": "기간", "valid_from": "2026-12-01T00:00:00Z", "valid_to": "2020-01-01T00:00:00Z"},
             "valid_from은 valid_to보다 늦을 수 없습니다."),
            ({"text": "기간", "valid_from": "2026-12-01T09:00:00+09:00", "valid_to": "2026-11-30T23:00:00"},
             "valid_from은 valid_to보다 늦을 수 없습니다."),
        ):
            with self.subTest(body=body):
                response = self.write({"kind": "decision", **body})
                self.assertEqual(response.status_code, 422, response.text)
                self.assertIn(detail, response.json()["detail"])
        same_instant = self.write({"kind": "decision", "text": "기간", "valid_from": "2026-12-01T09:00:00+09:00",
                                   "valid_to": "2026-12-01T00:00:00Z"})
        self.assertEqual(same_instant.status_code, 200, same_instant.text)
        search = self.client.get(f"/api/runs/{self.run_id}/memory", params={"q": "\x00ab"})
        self.assertEqual(search.status_code, 422, search.text)
        self.assertIn("제어 문자", search.json()["detail"])

    def test_brief_flags_a_cited_row_re_marked_after_the_note(self) -> None:
        run_id = _start_run(self.client, self.base, "stale")
        mark = {"selection": {"rows": [self.row(6)]}, "dry_run": False}
        url = f"/api/runs/{run_id}/actions/mark"
        self.assertEqual(self.client.post(url, json={**mark, "mark": {"status": "relevant"}}).status_code, 200)
        (fact,) = self.write({"kind": "fact", "text": "SanDisk 연결", "sources": [self.row(6)]}, run_id=run_id).json()["entries"]
        self.assertEqual(fact["sources"][0]["verdict_status"], "relevant")
        self.assertEqual(self.client.get(f"/api/runs/{run_id}/memory/brief").json()["stale"], [])
        before = self.client.get(f"/api/runs/{run_id}/memory/brief").json()["brief_id"]
        excluded = self.client.post(url, json={**mark, "mark": {"status": "excluded"}, "actor": {"kind": "human", "name": "lee"}})
        self.assertEqual(excluded.status_code, 200, excluded.text)
        brief = self.client.get(f"/api/runs/{run_id}/memory/brief").json()
        (stale,) = brief["stale"]
        self.assertEqual(
            (stale["citation_id"], stale["locator"], stale["was"], stale["now"], stale["by"]),
            (fact["citation_id"], "/events/6", "relevant", "excluded", "lee"),
        )
        self.assertIn("판정 변경", brief["text"])
        verdicts = self.client.get(f"/api/runs/{run_id}/memory/brief?since={before}").json()["changes_since"]
        self.assertEqual([(c["type"], c["now"]) for c in verdicts], [("verdict", "excluded")])

    def test_mark_writes_its_decision_in_the_same_transaction(self) -> None:
        run_id = _start_run(self.client, self.base, "mark")
        url = f"/api/runs/{run_id}/actions/mark"
        body = {
            "selection": {"rows": [self.row(7), self.row(8)]},
            "mark": {"status": "relevant", "add_tags": ["USB 반출"]},
            "actor": {"kind": "agent", "name": "triage-bot"},
            "memory": {"text": "USB 반출 의심 행 표시", "session_ref": "s-1"},
        }
        preview = self.client.post(url, json=body)
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertEqual(preview.json()["memory"], {"would_write": "decision", "source_count": 2})
        self.assertEqual(self.client.get(f"/api/runs/{run_id}/memory?state=all").json()["count"], 0, "a preview writes no note")
        bad = self.client.post(url, json={**body, "memory": {"text": " "}})
        self.assertEqual(bad.status_code, 422)
        with mock.patch(
            "rapidtriage.core.case_db.database.case_database.write_pending_mark_memory", side_effect=CaseDatabaseError("memory failed")
        ):
            failed = self.client.post(url, json={**body, "dry_run": False})
        self.assertEqual(failed.status_code, 400, failed.text)
        self.assertEqual(self.query("SELECT COUNT(*) FROM review_mark", run_id=run_id), [(0,)])
        with mock.patch("rapidtriage.core.case_db.database.case_database.write_review_marks", side_effect=CaseDatabaseError("marks failed")):
            self.assertEqual(self.client.post(url, json={**body, "dry_run": False}).status_code, 400)
        self.assertEqual(self.query("SELECT COUNT(*) FROM case_memory_entry", run_id=run_id), [(0,)])
        applied = self.client.post(url, json={**body, "dry_run": False})
        self.assertEqual(applied.status_code, 200, applied.text)
        memory = applied.json()["memory"]
        self.assertEqual((memory["kind"], memory["author"], memory["session_ref"]), ("decision", "agent:triage-bot", "s-1"))
        self.assertEqual([s["locator"] for s in memory["sources"]], ["/events/7", "/events/8"])
        self.assertEqual({s["verdict_status"] for s in memory["sources"]}, {"relevant"})
        history = self.client.get(f"/api/runs/{run_id}/review-history?collection=timeline&locator=/events/7").json()["entries"]
        self.assertEqual(history[0]["memory_refs"], [memory["citation_id"]])
        self.assertEqual(memory["sources"][0]["verdict_version"], history[0]["version"])
        (payload,) = self.query(
            "SELECT payload_json FROM case_memory_event ev JOIN case_memory_entry en ON en.id = ev.entry_id WHERE en.citation_id = ?",
            (memory["citation_id"],), run_id=run_id,
        )
        payload = json.loads(payload[0])
        tag_ids = [row[0] for row in self.query("SELECT id FROM case_tag WHERE name = 'USB 반출'", run_id=run_id)]
        self.assertEqual((payload["tag_ids"], payload["selected_count"], payload["sources_truncated"]), (tag_ids, 2, False))

    def test_verification_reads_warm_timeline_output_in_each_request(self) -> None:
        run_id = _start_run(self.client, self.base, "verify-warm")
        (entry,) = self.written(
            {"kind": "fact", "text": "synthetic note", "sources": [self.row(0), self.row(1)]},
            run_id=run_id,
        )
        path = self.store.output_path(run_id, "timeline").resolve()
        self.store.read_output(run_id, "timeline")
        url = f"/api/runs/{run_id}/memory/{entry['citation_id']}"
        open_path = Path.open
        reads = []

        def track_open(candidate, *args, **kwargs):
            if candidate == path:
                reads.append(candidate)
            return open_path(candidate, *args, **kwargs)

        with mock.patch.object(Path, "open", track_open):
            for _ in range(2):
                reads.clear()
                response = self.client.get(url, params={"verify": True})
                self.assertEqual(response.status_code, 200, response.text)
                self.assertTrue(response.json()["verify"]["ok"])
                self.assertEqual(reads, [path])

    def test_verify_rereads_the_cited_rows(self) -> None:
        (entry,) = self.written({"kind": "fact", "text": "검증 대상", "sources": [self.row(9)]})
        got = self.client.get(f"/api/runs/{self.run_id}/memory/{entry['citation_id']}").json()
        self.assertEqual(got["verify"]["ok"], True)
        self.assertEqual(got["sources"][0]["row_check"]["status"], "ok")
        self.assertEqual(got["sources"][0]["row_check"]["current"]["row_sha256"], entry["sources"][0]["row_sha256"])
        # WHY: a note whose digest is not the row's (written on another version of the output).
        path, case_id = self.database()
        source = MemorySource(**{key: entry["sources"][0][key] for key in ("collection", "kind", "locator", "target_type", "target_id")},
                              row_sha256="0" * 64)
        with CaseDatabase(path).write_transaction() as connection:
            (other,) = write_entries(connection, case_id, [MemoryDraft(kind="fact", text="다른 판본", claim_level="observed", sources=[source])],
                                     author="kim")
        mismatch = self.client.get(f"/api/runs/{self.run_id}/memory/{other['citation_id']}").json()
        self.assertEqual(mismatch["verify"]["ok"], False)
        self.assertEqual(mismatch["verify"]["warnings"], [{"locator": "/events/9", "type": "hash-mismatch"}])

    def test_report_appendix_is_opt_in_and_names_authors_and_levels(self) -> None:
        run_id = _start_run(self.client, self.base, "report")
        agent = {"kind": "agent", "name": "triage-bot"}
        entries = self.write(
            {"kind": "fact", "text": "SanDisk 연결 04-20 14:03", "sources": [self.row(1)]},
            {"kind": "hypothesis", "text": "반출 의심"},
            {"kind": "decision", "text": "철회할 결정"},
            run_id=run_id, actor=agent,
        ).json()["entries"]
        withdrawn = entries[2]["citation_id"]
        self.client.post(f"/api/runs/{run_id}/memory/{withdrawn}/withdraw", json={"reason": "오기"})
        plain = self.client.post(f"/api/runs/{run_id}/case-report", json={})
        self.assertEqual(plain.status_code, 200, plain.text)
        self.assertNotIn("분석 메모(참고)", plain.json()["markdown"])
        report = self.client.post(f"/api/runs/{run_id}/case-report", json={"include_case_memory": True})
        self.assertEqual(report.status_code, 200, report.text)
        markdown = report.json()["markdown"]
        appendix = markdown[markdown.index("## 부록. 분석 메모(참고)"):]
        self.assertIn("증거가 아닙니다", appendix)
        self.assertIn("`agent:triage-bot`", appendix)
        self.assertIn("메모상 사실(근거 행 1건) · 관찰(observed)", appendix)
        self.assertIn("가설(의심 후보", appendix)
        self.assertIn("다시 확인: 작성 당시와 같음", appendix)
        self.assertIn("철회된 항목 1건", appendix)
        self.assertNotIn("철회할 결정", appendix)
        self.assertLess(appendix.index("A. 메모상 사실"), appendix.index("C. 분석관 해석"))
        path, case_id = self.database(run_id)
        export = self.client.post("/api/case-db/report-export", json={"database": str(path), "case_id": case_id, "include_case_memory": True})
        self.assertEqual(export.status_code, 200, export.text)
        actions = [event["action"] for event in export.json()["audit_integrity"]["events"]]
        self.assertEqual(actions.count("memory.created"), 3)
        self.assertIn("memory.withdrawn", actions)
        self.assertEqual(export.json()["case_memory"]["closed_counts"], {"superseded": 0, "withdrawn": 1})
        without = self.client.post("/api/case-db/report-export", json={"database": str(path), "case_id": case_id})
        self.assertNotIn("case_memory", without.json())

    def test_search_uses_trigram_and_substring(self) -> None:
        self.written({"kind": "decision", "text": "E: 드라이브로 설계도면을 반출함"})
        trigram = self.client.get(f"/api/runs/{self.run_id}/memory", params={"q": "설계도면"}).json()
        self.assertEqual(trigram["search_mode"], "trigram")
        self.assertTrue(any("설계도면을" in entry["text"] for entry in trigram["entries"]))
        short = self.client.get(f"/api/runs/{self.run_id}/memory", params={"q": "반출", "kind": "decision"}).json()
        self.assertEqual(short["search_mode"], "substring")
        self.assertTrue(short["entries"])
        self.assertEqual(self.client.get(f"/api/runs/{self.run_id}/memory?state=gone").status_code, 422)

    def test_catalog_lists_the_memory_actions(self) -> None:
        ids = {action["id"] for action in self.client.get("/api/actions").json()["actions"]}
        self.assertGreaterEqual(
            ids, {"memory-brief", "memory-search", "memory-get", "memory-write", "memory-withdraw", "memory-done", "memory-case"}
        )

    def test_workspace_case_merges_linked_runs_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            store = RunJobStore()
            app = create_app(store, auth_token="rapidtriage-test-token", cases_db_path=Path(temp) / "cases.db",
                             case_db_roots=[temp])
            with TestClient(app, headers={"X-RapidTriage-Token": "rapidtriage-test-token"}) as client:
                runs = [_start_run(client, Path(temp), name) for name in ("w1", "w2")]
                case = client.post("/api/cases", json={"case_number": "2026-고단-77", "name": "반출", "case_type": "횡령",
                                                       "examiner": "홍길동", "requester": "검찰"})
                self.assertEqual(case.status_code, 201, case.text)
                case_id = case.json()["case"]["case_id"]
                for number, run_id in enumerate(runs, start=1):
                    linked = client.post(f"/api/cases/{case_id}/runs/link", json={"run_id": run_id, "evidence_number": f"E-0{number}"})
                    self.assertEqual(linked.status_code, 201, linked.text)
                    written = client.post(f"/api/runs/{run_id}/memory", json={"entries": [{"kind": "open_item", "text": f"처리 작업 {number} 남은 일"}]})
                    self.assertEqual(written.status_code, 200, written.text)
                merged = client.get(f"/api/cases/{case_id}/memory")
                self.assertEqual(merged.status_code, 200, merged.text)
                body = merged.json()
                self.assertTrue(body["read_only"])
                self.assertEqual({entry["run_id"] for entry in body["entries"]}, set(runs))
                self.assertEqual(sorted(entry["text"] for entry in body["entries"]), ["처리 작업 1 남은 일", "처리 작업 2 남은 일"])
                self.assertEqual([run["entry_count"] for run in body["runs"]], [1, 1])
                # A case-wide read must not reopen a database through a previous writer.
                store.get(runs[1]).superseded_by = "replacement"
                replaced = client.get(f"/api/cases/{case_id}/memory").json()
                self.assertEqual([entry["run_id"] for entry in replaced["entries"]], [runs[0]])
                retired = next(row for row in replaced["runs"] if row["run_id"] == runs[1])
                self.assertIn("replacement", retired["error"])
                self.assertNotIn("run_case_id", retired)
                store.get(runs[1]).superseded_by = None
                path, _ = canonical_run_case(store.get(runs[1]).summary, runs[1])
                for leftover in (path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")):
                    leftover.unlink(missing_ok=True)
                path.write_bytes(b"not a database " * 256)
                damaged = client.get(f"/api/cases/{case_id}/memory")
                self.assertEqual(damaged.status_code, 200, damaged.text)
                body = damaged.json()
                self.assertEqual([entry["text"] for entry in body["entries"]], ["처리 작업 1 남은 일"])
                errors = {run["run_id"]: run.get("error") for run in body["runs"]}
                self.assertIsNone(errors[runs[0]])
                self.assertIn("케이스 DB", errors[runs[1]])
                # WHY: a legacy import's output folder is unproven, so its SQLite case DB is never read as evidence notes.
                store.get(runs[0]).origin = "imported"
                legacy = client.get(f"/api/cases/{case_id}/memory")
                self.assertEqual(legacy.status_code, 200, legacy.text)
                self.assertEqual(legacy.json()["entries"], [])
                legacy_runs = {run["run_id"]: run for run in legacy.json()["runs"]}
                self.assertEqual(legacy_runs[runs[0]]["error"], UNCONFINED_IMPORT_MESSAGE)
                self.assertNotIn("run_case_id", legacy_runs[runs[0]])
                self.assertEqual(client.get("/api/cases/nope/memory").status_code, 404)


if __name__ == "__main__":
    unittest.main()
