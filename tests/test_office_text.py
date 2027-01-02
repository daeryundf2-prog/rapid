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


def test_powerpoint_search_reads_the_listed_parts_in_presentation_order(tmp_path: Path) -> None:
    path = tmp_path / "일정.pptx"
    with ZipFile(path, "w") as archive:
        archive.writestr(
            "ppt/presentation.xml",
            '<p:presentation xmlns:p="urn:p" xmlns:r="urn:r"><p:sldIdLst>'
            '<p:sldId id="260" r:id="r2"/><p:sldId id="258" r:id="r3"/><p:sldId id="256" r:id="r1"/>'
            '</p:sldIdLst></p:presentation>',
        )
        archive.writestr(
            "ppt/_rels/presentation.xml.rels",
            '<Relationships><Relationship Id="r1" Type="urn:r/slide" Target="slides/slide1.xml"/>'
            '<Relationship Id="r2" Type="urn:r/slide" Target="/ppt/slides/표지.xml"/>'
            '<Relationship Id="r3" Type="urn:r/slide" Target="slides/slide2.xml"/></Relationships>',
        )
        for name, text in (("slide1", "종료"), ("slide2", "진행"), ("표지", "시작")):
            archive.writestr(
                f"ppt/slides/{name}.xml",
                f'<p:sld xmlns:p="urn:p" xmlns:a="urn:a"><p:sp><p:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp></p:sld>',
            )
    assert extract_document_text(path, "pptx").text == "시작\n\n진행\n\n종료"
    assert extract_redacted_text(path, "pptx", include_layout=True)[0].splitlines()[::3] == ["표지.xml", "slide2.xml", "slide1.xml"]
    assert document_look(path, rows=4, columns=3)["lines"] == ["시작"]
    assert run_docs_search(tmp_path, ["시작 진행 종료", "종료 진행"], manifest={})["results"][0]["matched_keywords"] == ["시작 진행 종료"]
