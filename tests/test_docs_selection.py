from email.message import EmailMessage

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
