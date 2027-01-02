from pathlib import Path
from zipfile import ZipFile

from rapidtriage.core.docs import (
    extract_document_text,
    extract_redacted_text,
    run_docs_search,
)
from rapidtriage.core.document_look import document_look, document_pane


def test_word_tracks_deletion_of_the_whole_row_outside_its_paragraphs(tmp_path: Path) -> None:
    path = tmp_path / "결재.docx"
    with ZipFile(path, "w") as archive:
        archive.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:tbl>'
            '<w:tr><w:trPr><w:del w:id="2" w:author="Synthetic"/></w:trPr><w:tc>'
            '<w:p><w:r><w:t>승</w:t></w:r><w:r><w:t>인</w:t></w:r></w:p>'
            '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>지급</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
            '</w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>보류</w:t></w:r></w:p></w:tc></w:tr>'
            '</w:tbl></w:body></w:document>',
        )
    assert extract_document_text(path, "docx").text == "보류\n\n승인\n\n지급"
    assert extract_redacted_text(path, "docx", include_layout=True) == ("[추적 삭제: 승인]\n[추적 삭제: 지급]\n보류", False)
    assert document_look(path, rows=4, columns=3)["lines"] == ["보류"]
    pane = document_pane(path, sheet=None, rows=4, columns=3)
    assert len(pane["blocks"][0]["rows"]) == 1
    assert "지운 글자" in pane["note"]
    assert run_docs_search(tmp_path, ["승인", "지급", "보류"], manifest={})["results"][0]["matched_keywords"] == ["승인", "지급", "보류"]
