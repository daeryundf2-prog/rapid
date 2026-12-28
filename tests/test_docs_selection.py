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
