"""Tags are removed from message text, words between angle brackets are not.

HTML, 13.2.5.6 "Tag open state": ``<`` starts a tag only before an ASCII letter, ``/``, ``!`` or ``?``; before any
other character it is text. Slack "Formatting text for app surfaces": links are ``<https://host|label>``, user
mentions ``<@U123>``, channels ``<#C123|name>``. Teams stores ``RichText/Html``, Skype ``body_xml``.
"""

from __future__ import annotations

import email
import tempfile
import time
import unittest
from email import policy
from pathlib import Path

from rapidtriage.artifacts._markup import strip_certain_tags, strip_html_tags
from rapidtriage.artifacts.cloud.mail import extract_email_text_body
from rapidtriage.artifacts.cloud.messages import normalize_cloud_message
from rapidtriage.artifacts.email.message_parts import message_body_summary
from rapidtriage.artifacts.email_pst.pffexport import pffexport_message
from rapidtriage.artifacts.email_pst.readpst import mbox_message
from rapidtriage.artifacts.windows.messenger import classify
from rapidtriage.artifacts.windows.system.sqlite_inventory import (
    decode_activity_notification_text_hint,
)
from rapidtriage.core.docs.extraction import extract_text


class ChatTextTests(unittest.TestCase):
    def test_text_that_is_no_tag_stays(self) -> None:
        for text in (
            "if a < 5 and b > 3 ok",
            "a <b and c> d",
            "a<b>c",
            "mail <kim@example.test> now",
            "use <your password> here",
            "see <https://evil.example/x|link>",
            "<@U123> pay today in <#C123|general>",
            "<!here> <mailto:a@example.test|a>",
        ):
            with self.subTest(text=text):
                self.assertEqual(classify.clean_message_text(text, 200), (text, "text", False))

    def test_teams_and_skype_markup_is_removed(self) -> None:
        for text, expected in (
            ("<div>one<br>two</div>", "one two"),
            ("<p>see <b>file</b> &amp; reply</p>", "see file & reply"),
            ('<at id="0">Kim</at> 5 &lt; 6', "Kim 5 < 6"),
            ('<ss type="smile">:)</ss> <e_m ts="1"/> ok', ":) ok"),
            ('<img itemscope src="a>b.png" alt="x">done', "done"),
            ("<partlist><part><name>Kim</name></part></partlist>", "Kim"),
            ("<!-- a > b -->text</div>", "text"),
        ):
            with self.subTest(text=text):
                self.assertEqual(classify.clean_message_text(text, 200), (expected, "html", False))

    def test_a_link_keeps_its_target(self) -> None:
        """Teams and Skype write links as ``<a href>``; they read like Slack's ``<target|label>``, and a label that
        is the target itself is not repeated."""
        for text, expected in (
            ('<p>see <a href="https://evil.example/x?a=1&amp;b=2" rel="noreferrer">the <b>plan</b></a>, ok</p>', "see <https://evil.example/x?a=1&b=2|the plan>, ok"),
            ('<a href="https://evil.example/">https://evil.example/</a>', "<https://evil.example/>"),
            ('<a href="https://e.example/?a&amp;b">https://e.example/?a&b</a>', "<https://e.example/?a&b>"),
            ("<a title='x' HREF = 'mailto:a@example.test'>a@example.test</a>", "<mailto:a@example.test|a@example.test>"),
            ('<a href="https://a.example"><img src="x"></a>', "<https://a.example>"),
            ('<a href="https://a.example">one <a href="https://b.example">two</a>', "<https://a.example|one><https://b.example|two>"),
            ('go <a href="https://a.example">rest of the text', "go <https://a.example> rest of the text"),
            ('<a id="top">heading</a>', "heading"),
        ):
            with self.subTest(text=text):
                self.assertEqual(classify.clean_message_text(text, 200), (expected, "html", False))

    def test_damaged_markup_takes_linear_time(self) -> None:
        for piece in ('<a href="x">', '<a href="x">y</a>', "<!--", "<a b='", '<a b="', "<a ", "<a b=' q=\" ", "<!doctype "):
            with self.subTest(piece=piece):
                started = time.process_time()
                strip_certain_tags(piece * (400_000 // len(piece)) + ">")
                self.assertLess(time.process_time() - started, 5)

    def test_notification_text_hint(self) -> None:
        hint = decode_activity_notification_text_hint("price < 5 and stock > 3")
        self.assertEqual((hint["preview"], hint["format"]), ("price < 5 and stock > 3", "plain-text"))
        hint = decode_activity_notification_text_hint('<toast launch="x"><text>5 &lt; 6</text></toast>')
        self.assertEqual((hint["preview"], hint["format"]), ("5 &lt; 6", "xml-or-html-text"))
        self.assertEqual(decode_activity_notification_text_hint("<toast/>")["status"], "empty-after-tag-strip")


class MailTextTests(unittest.TestCase):
    PLAIN = "a < 5 and b > 3, see <https://evil.example/x>"

    def test_exported_plain_body_is_not_read_as_html(self) -> None:
        """Outlook writes a link of the plain-text body as ``label <https://host>``."""
        with tempfile.TemporaryDirectory() as temp:
            item = Path(temp)
            (item / "Message.txt").write_text(self.PLAIN, encoding="utf-8")
            self.assertEqual(pffexport_message(item, folder="Inbox", deleted="")["body_preview"], self.PLAIN)
            (item / "Message.txt").unlink()
            (item / "Message.html").write_text("<p>a < 5 and <b>b</b></p>", encoding="utf-8")
            self.assertEqual(pffexport_message(item, folder="Inbox", deleted="")["body_preview"], "a < 5 and b")
        for subtype, body, expected in (("plain", self.PLAIN, self.PLAIN), ("html", "<p>a < 5 and <b>b</b></p>", "a < 5 and b")):
            with self.subTest(subtype=subtype):
                message = email.message_from_string(f"Content-Type: text/{subtype}\n\n{body}", policy=policy.default)
                self.assertEqual(mbox_message(message, folder="Inbox", deleted="")["body_preview"], expected)

    def test_less_than_in_html_is_text(self) -> None:
        body = "<p>a < 5 and <b>b</b> > 3</p>"
        message = email.message_from_string(f"Content-Type: text/html\n\n{body}", policy=policy.default)
        self.assertEqual(message_body_summary(message)[0], "a < 5 and b > 3")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "a.html"
            path.write_text(body, encoding="utf-8")
            self.assertEqual(extract_text(path, "html"), "a < 5 and b > 3")

    def test_html_mail_shows_its_characters(self) -> None:
        """HTML specification 13.5 (named character references) and 13.2.5.80 (numeric): U+C548 is 50504, U+B155 is 45397."""
        body = "<style>p{color:red}</style><p>&#50504;&#xB155; A&nbsp;B &amp;lt; C</p><script>x()</script><!-- hidden > note -->"
        expected = "안녕 A B &lt; C"
        message = email.message_from_string(f"Content-Type: text/html\n\n{body}", policy=policy.default)
        self.assertEqual(message_body_summary(message)[0], expected)
        self.assertEqual(mbox_message(message, folder="Inbox", deleted="")["body_preview"], expected)
        self.assertEqual(extract_email_text_body(message).split(), expected.split())
        teams = normalize_cloud_message({"id": "1", "chatId": "c", "body": {"contentType": "html", "content": body}}, source_path="teams/a.json")
        self.assertEqual(teams["message_text_preview"], expected)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "a.html"
            path.write_text(body.replace("<!-- hidden > note -->", ""), encoding="utf-8")
            self.assertEqual(extract_text(path, "html"), expected)

    def test_a_comment_or_an_unclosed_quote_does_not_make_a_tag_of_the_text(self) -> None:
        for body, shown in (
            ("a <<!-- note -->b and c> d", "a <b and c> d"),
            ('<a href="x>"text" to you</a> <i>end</i>', '"text" to you end'),
            ("wo<b>r</b>d<!-- a > b -->s", "words"),
        ):
            with self.subTest(body=body):
                self.assertEqual(" ".join(strip_html_tags(body).split()), shown)

    def test_damaged_mail_markup_takes_linear_time(self) -> None:
        for piece in ("<a", "<!--", "<style ", "<script>", "<style></style ", "</style>", "<!-- <style"):
            with self.subTest(piece=piece):
                started = time.process_time()
                strip_html_tags(piece * (400_000 // len(piece)))
                self.assertLess(time.process_time() - started, 5)


if __name__ == "__main__":
    unittest.main()
