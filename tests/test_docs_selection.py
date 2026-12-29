from email.message import EmailMessage

import pytest

from rapidtriage.core.docs import run_docs_search


def test_enclosed_message_owns_body_and_attachments(tmp_path):
    mail = EmailMessage()
    mail.set_content("cover")
    child = EmailMessage()
    child["Subject"] = "invoice"
    child.set_content("meeting")
    child.add_attachment(b"", maintype="text", subtype="plain", filename="empty.txt")
    mail.add_attachment(child, filename="letter.eml")
    (tmp_path / "mail.eml").write_bytes(mail.as_bytes())
    texts = []
    result = run_docs_search(tmp_path, ["invoice"], manifest={}, text_sink=lambda _, text, err: texts.append(text))
    assert texts[0].count("meeting") == 1
    assert texts[0].index("letter.eml") < texts[0].index("invoice") < texts[0].index("meeting")
    assert result["candidates"][0]["attachments_indexed"] == ["letter.eml"]
    assert result["summary"]["attachments"]["not_indexed_status_counts"] == {"empty": 1}


def test_markup_keeps_inline_word_and_block_boundary():
    from rapidtriage.core.docs.mail_text import _strip_markup
    from rapidtriage.core.docs.office_text import _extract_xml_text

    text = "<doc><p>Nova<span>Pay</span>Day</p><p>Next <b>word</b></p></doc>"
    expected = "NovaPayDay Next word"
    assert _strip_markup(text, html_inline=True) == expected
    assert " ".join(_extract_xml_text(text.encode(), odf=True)) == expected


def test_limit_disclosed_only_when_listing_cut(tmp_path):
    (tmp_path / "a.txt").write_text("invoice", encoding="utf-8")
    assert run_docs_search(tmp_path, [], limit=1, manifest={})["summary"].get("candidate_listing_complete", True)
    (tmp_path / "b.txt").write_text("invoice", encoding="utf-8")
    summary = run_docs_search(tmp_path, [], limit=1, manifest={})["summary"]
    assert summary["candidate_listing_complete"] is False
    assert summary["candidate_listing_reason"] == "limit" and summary["candidate_limit"] == 1


def test_html_documents_and_mail_join_inline_text_across_attributes_and_comments(tmp_path):
    from rapidtriage.artifacts._markup import strip_html_tags
    from rapidtriage.core.docs import extract_document_text

    for fragment in ('MI<span title="A > B">NT</span>', "MI<a title='a > b'>NT</a>", "MI<!-- a > b -->NT"):
        body = f"<p>{fragment}</p><p>TAIL &amp; more</p>"
        assert " ".join(strip_html_tags(body).split()) == "MINT TAIL & more"
        path = tmp_path / "doc.html"
        path.write_text(body, encoding="utf-8")
        assert extract_document_text(path, "html").text == "MINT TAIL & more"
        mail = EmailMessage()
        mail.set_content(body, subtype="html")
        path = tmp_path / "doc.eml"
        path.write_bytes(mail.as_bytes())
        assert "MINT TAIL & more" in extract_document_text(path, "eml").text


@pytest.mark.parametrize("markup,shown", [
    ("<a href=http://x.invalid/?a=b>MINT</a> TAIL", "MINT TAIL"),
    ('<p class="x"style="y">MINT</p>', "MINT"),
    ('<td width="10%"">MINT</td>', "MINT"),
    ("<![if !vml]>MINT<![endif]>", "MINT"),
    ("<?php echo 1 ?>MINT", "MINT"),
    ("<div " + " ".join(f'a{n}="{n}"' for n in range(80)) + ">MINT</div>", "MINT"),
    ('<a title="open>MINT</a> and <a title="x">TAIL</a>', "MINT and TAIL"),
    ("<!-- a <!-- b -->MINT", "MINT"),
    ("a < 5 and b > 3", "a < 5 and b > 3"),
    ("Kim <kim@example.invalid> wrote", "Kim <kim@example.invalid> wrote"),
    ("MINT <b", "MINT <b"),
])
def test_loosely_written_html_shows_its_text_and_no_markup(markup, shown):
    from rapidtriage.artifacts._markup import strip_html_tags

    assert " ".join(strip_html_tags(markup).split()) == shown
