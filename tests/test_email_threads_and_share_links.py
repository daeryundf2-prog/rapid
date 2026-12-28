"""메일: 누가 받았는지(Cc·Bcc), 어떻게 오갔는지(대화), 드라이브 링크가 언제 나갔는지.

The viewer payload already grouped the mailbox into threads and the console ignored it; Bcc and the
cloud links in a body were never read at all. These tests pin what the preview now hands over.
"""

from __future__ import annotations

import tempfile
import unittest
from email import policy
from email.message import EmailMessage
from pathlib import Path

HAS_FASTAPI = True
try:
    from rapidtriage.api.app.email import body_share_links, build_email_preview
except ModuleNotFoundError as exc:  # pragma: no cover - the server extra is optional
    if exc.name != "fastapi":
        raise
    HAS_FASTAPI = False


def message(
    *,
    subject: str,
    sender: str,
    to: str,
    body: str,
    cc: str = "",
    bcc: str = "",
    date: str = "",
    message_id: str = "",
    in_reply_to: str = "",
) -> EmailMessage:
    mail = EmailMessage(policy=policy.SMTP)
    mail["Subject"] = subject
    mail["From"] = sender
    mail["To"] = to
    if cc:
        mail["Cc"] = cc
    if bcc:
        mail["Bcc"] = bcc
    if date:
        mail["Date"] = date
    if message_id:
        mail["Message-ID"] = message_id
    if in_reply_to:
        mail["In-Reply-To"] = in_reply_to
    mail.set_content(body)
    return mail


class ShareLinkTests(unittest.TestCase):
    """The host list is the catalogue's `cloud` class, not a second list."""

    def test_cloud_links_are_picked_out_and_other_links_are_left_alone(self) -> None:
        if not HAS_FASTAPI:
            self.skipTest("fastapi is required for the email viewer")
        body = (
            "자료는 https://drive.google.com/file/d/ABC123/view?usp=sharing 에 올렸습니다.\n"
            "백업 https://we.tl/t-XyZ, 사내 위키 https://wiki.example.test/page,\n"
            "기사 https://news.naver.com/article/1 참고.\n"
            "같은 링크 다시: https://drive.google.com/file/d/ABC123/view?usp=sharing."
        )
        links = body_share_links(body)
        self.assertEqual(
            [item["host"] for item in links],
            ["drive.google.com", "we.tl"],
            "클라우드 저장소만, 뉴스·사내 위키는 아니다",
        )
        # The trailing full stop of the sentence is not part of the URL, and a repeat is one link.
        self.assertEqual(links[0]["url"], "https://drive.google.com/file/d/ABC123/view?usp=sharing")
        self.assertEqual(body_share_links(""), [])
        self.assertEqual(body_share_links("링크 없음"), [])

    def test_a_body_full_of_links_is_capped(self) -> None:
        if not HAS_FASTAPI:
            self.skipTest("fastapi is required for the email viewer")
        from rapidtriage.api.app.email import MAX_SHARE_LINKS_PER_MESSAGE

        body = "\n".join(f"https://drive.google.com/file/d/{index}/view" for index in range(60))
        self.assertEqual(len(body_share_links(body)), MAX_SHARE_LINKS_PER_MESSAGE)


class MailboxPreviewTests(unittest.TestCase):
    def test_preview_carries_bcc_reply_headers_share_links_and_threads(self) -> None:
        if not HAS_FASTAPI:
            self.skipTest("fastapi is required for the email viewer")
        first = message(
            subject="분기 자료",
            sender="a@example.test",
            to="b@example.test",
            cc="c@example.test",
            bcc="hidden@example.test",
            date="Mon, 2 Feb 2026 09:00:00 +0900",
            message_id="<m1@example.test>",
            body="공유합니다 https://drive.google.com/file/d/Q1/view",
        )
        reply = message(
            subject="Re: 분기 자료",
            sender="b@example.test",
            to="a@example.test",
            date="Mon, 2 Feb 2026 11:00:00 +0900",
            message_id="<m2@example.test>",
            in_reply_to="<m1@example.test>",
            body="받았습니다",
        )
        other = message(
            subject="점심",
            sender="d@example.test",
            to="a@example.test",
            date="Tue, 3 Feb 2026 12:00:00 +0900",
            message_id="<m3@example.test>",
            body="같이 먹죠",
        )

        with tempfile.TemporaryDirectory() as temporary:
            mbox = Path(temporary) / "mail.mbox"
            mbox.write_bytes(
                b"".join(
                    b"From sender@example.test Mon Feb  2 09:00:00 2026\n" + mail.as_bytes(policy=policy.SMTP) + b"\n"
                    for mail in (first, reply, other)
                )
            )
            preview = build_email_preview(mbox, ".mbox", run_id="run-mail")

        payload = preview["email"]
        messages = payload["messages"]
        self.assertEqual(len(messages), 3)

        # 누가 받았는지: Cc was shown before, Bcc was parsed away.
        self.assertEqual(messages[0]["cc"], "c@example.test")
        self.assertEqual(messages[0]["bcc"], "hidden@example.test")
        # 어떻게 오갔는지: the reply names the message it answers.
        self.assertEqual(messages[1]["in_reply_to"], "<m1@example.test>")
        # 드라이브 링크가 언제 나갔는지: the link sits on the message that carries its date.
        self.assertEqual(
            [link["url"] for link in messages[0]["share_links"]],
            ["https://drive.google.com/file/d/Q1/view"],
        )
        self.assertEqual(messages[1]["share_links"], [])
        self.assertIn("2026", messages[0]["date"])

        # The two subjects of one conversation group together; 점심 is its own.
        threads = payload["conversation_view"]["threads"]
        self.assertEqual(payload["thread_count"], len(threads))
        by_count = sorted(threads, key=lambda thread: -int(thread["message_count"]))
        self.assertEqual(int(by_count[0]["message_count"]), 2)
        self.assertEqual(int(by_count[1]["message_count"]), 1)
        self.assertTrue(all(thread.get("participants") for thread in threads))
        self.assertEqual(
            [entry["message_id"] for entry in by_count[0]["message_order"]],
            ["<m1@example.test>", "<m2@example.test>"],
        )


class ReviewFindingTests(unittest.TestCase):
    """PR #153 review: storage order, quoted links and particles glued to URLs."""

    def setUp(self) -> None:
        if not HAS_FASTAPI:
            self.skipTest("fastapi is required for the email viewer")

    def preview_of(self, *mails: EmailMessage) -> dict:
        with tempfile.TemporaryDirectory() as temporary:
            mbox = Path(temporary) / "mail.mbox"
            mbox.write_bytes(
                b"".join(
                    b"From sender@example.test Mon Feb  2 09:00:00 2026\n" + mail.as_bytes(policy=policy.SMTP) + b"\n"
                    for mail in mails
                )
            )
            return build_email_preview(mbox, ".mbox", run_id="run-mail")["email"]

    def test_thread_includes_bcc_only_when_recorded(self) -> None:
        from rapidtriage.api.app.email.conversation import build_email_threads

        for n in range(6):
            row = {"from": f"{n}@example.test", "to": "to@example.test", "cc": "cc@example.test"}
            expected = set(row.values())
            if n == 5:
                row["bcc"] = "blind@example.test"
                expected.add(row["bcc"])
            thread, = build_email_threads([row])
            self.assertEqual(set(thread["participants"]), expected)
            self.assertEqual(thread.get("bcc_participants", []), [row["bcc"]] if n == 5 else [])

    def test_replies_follow_parents_across_more_than_one_generation(self) -> None:
        from rapidtriage.api.app.email.conversation import build_email_threads

        for count in range(1, 11):
            with self.subTest(count=count):
                rows = [{"index": i, "message_id": f"<m{i}@example.test>", "in_reply_to": f"<m{i-1}@example.test>" if i > 1 else ""} for i in range(1, count + 1)]
                threads = build_email_threads(rows[::-1])
                self.assertEqual([sorted(thread["message_indices"]) for thread in threads], [list(range(1, count + 1))])

    def test_blind_recipients_stay_with_the_message_that_recorded_them(self) -> None:
        letters = [
            message(subject="Report", sender=f"a{i}@example.test", to=f"b{i}@example.test",
                    bcc=f"z{i}@example.test", message_id=f"<m{i}@example.test>",
                    in_reply_to=f"<m{i-1}@example.test>" if i else "", body="Report")
            for i in range(10)
        ]
        payload = self.preview_of(*letters)
        thread, = payload["conversation_view"]["threads"]
        self.assertEqual(set(thread["participants"]), {str(m[field]) for m in letters for field in ("From", "To", "Bcc")})
        self.assertEqual(thread["bcc_participants"], [str(m["Bcc"]) for m in letters])
        original = payload["email_conversation_manifest"]["messages"]
        self.assertEqual([m["bcc"] for m in original], thread["bcc_participants"])
        for i in (0, 1):
            letters[i].replace_header("Bcc", f"z{1-i}@example.test")
        changed = self.preview_of(*letters)["email_conversation_manifest"]["messages"]
        self.assertNotEqual(original[0]["message_hash"], changed[0]["message_hash"])
        self.assertEqual(original[2:], changed[2:])

    def test_long_reply_chain_and_a_tail_before_a_cycle(self) -> None:
        from rapidtriage.api.app.email.conversation import build_email_threads

        rows = [{"index": i, "message_id": f"<{i}>", "in_reply_to": f"<{i-1}>" if i else ""}
                for i in range(2000)]
        for order in (rows, rows[::-1]):
            thread, = build_email_threads(order)
            self.assertEqual(sorted(thread["message_indices"]), list(range(2000)))
        # WHY: An earlier ID can enter a cycle without providing evidence of its root.
        cycle = [{"index": 1, "message_id": "b", "in_reply_to": "c"},
                 {"index": 2, "message_id": "c", "in_reply_to": "b"}]
        tail = {"index": 3, "message_id": "a", "in_reply_to": "b"}
        first = {"index": 4, "message_id": "0", "in_reply_to": "a"}
        expected, = build_email_threads(cycle)
        thread, = build_email_threads([first, tail, *cycle])
        self.assertEqual(thread["thread_id"], expected["thread_id"])
        self.assertEqual(thread["message_count"], 4)

    def test_reciprocal_references_do_not_split_on_storage_order(self) -> None:
        from rapidtriage.api.app.email.conversation import build_email_threads

        rows = [
            {"index": i, "message_id": f"<{name}@x>", "in_reply_to": f"<{parent}@x>"}
            for i, (name, parent) in enumerate((("a", "b"), ("b", "a"), ("c", "a")), start=1)
        ]
        forward, = build_email_threads(rows)
        reverse, = build_email_threads(rows[::-1])
        self.assertEqual(forward["thread_id"], reverse["thread_id"])
        self.assertEqual(sorted(forward["message_indices"]), [1, 2, 3])

    def test_reply_stored_before_original_still_runs_first_to_last(self) -> None:
        original = message(
            subject="분기 자료",
            sender="a@example.test",
            to="b@example.test",
            # 09:00 KST = 00:00 UTC; the reply's 01:30 UTC is later in time though "earlier" as text.
            date="Mon, 2 Feb 2026 09:00:00 +0900",
            message_id="<m1@example.test>",
            body="공유합니다",
        )
        reply = message(
            subject="Re: 분기 자료",
            sender="b@example.test",
            to="a@example.test",
            date="Mon, 2 Feb 2026 01:30:00 +0000",
            message_id="<m2@example.test>",
            in_reply_to="<m1@example.test>",
            body="받았습니다",
        )
        later = message(
            subject="점심",
            sender="d@example.test",
            to="a@example.test",
            date="Fri, 6 Feb 2026 12:00:00 +0900",
            message_id="<m3@example.test>",
            body="같이 먹죠",
        )
        payload = self.preview_of(reply, later, original)
        threads = payload["conversation_view"]["threads"]
        self.assertEqual([thread["subject"] for thread in threads], ["분기 자료", "점심"])
        self.assertEqual(threads[0]["first_date"], "Mon, 02 Feb 2026 09:00:00 +0900")
        self.assertEqual(threads[0]["last_date"], "Mon, 02 Feb 2026 01:30:00 +0000")
        self.assertEqual(
            [entry["message_id"] for entry in threads[0]["message_order"]],
            ["<m1@example.test>", "<m2@example.test>"],
        )

    def test_link_quoted_in_a_reply_stays_with_the_original_sender(self) -> None:
        body = (
            "확인했습니다 https://drive.google.com/file/d/NEW/view\n\n"
            "> 공유합니다 https://drive.google.com/file/d/Q1/view\n"
            ">> https://www.dropbox.com/s/OLD/a.zip\n"
        )
        self.assertEqual(
            [link["url"] for link in body_share_links(body)],
            ["https://drive.google.com/file/d/NEW/view"],
        )

    def test_korean_particles_are_not_part_of_the_url(self) -> None:
        for particle in ("입니다", "을", "를", "로", "에서", "이에요.", "）"):
            with self.subTest(particle=particle):
                links = body_share_links(f"링크는 https://we.tl/t-XyZ{particle} 확인")
                self.assertEqual([link["url"] for link in links], ["https://we.tl/t-XyZ"])
        encoded = body_share_links("https://drive.google.com/drive/folders/%EC%9E%90%EB%A3%8C?usp=sharing입니다")
        self.assertEqual(
            [link["url"] for link in encoded],
            ["https://drive.google.com/drive/folders/%EC%9E%90%EB%A3%8C?usp=sharing"],
        )


if __name__ == "__main__":
    unittest.main()
