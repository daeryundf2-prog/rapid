"""Run report markdown: evidence text stays in its field and shortened lists say how much they leave out."""

from __future__ import annotations

import pytest

from rapidtriage.core.report_document import read_report
from rapidtriage.core.run_report import _reading_order, build_run_report

FORGED = "a`b\n## Forged\n- forged | x |"


def _report(count: int, text: str = "x") -> str:
    summary = {
        "mode": "fraud", "root": "r", "output_dir": "o", "steps": [], "matched_rules": [text],
        "summary": {"matched_keyword_counts": {text: 1}},
        "highlights": {
            key: [{"path": text, "categories": [], "size": 1, "modified_at": text}]
            for key in ("recent_file_candidates", "large_file_candidates", "preferred_location_candidates")
        },
        "ioc_hits": [{"type": "url", "value": text, "rule_id": text}] * count,
        "compare_results": [{"timestamp": text, "status": text, "path": text, "summary": text}] * count,
        "carving": {"skipped": [{"path": text}]},
        "disclosures": {},
    }
    return build_run_report(
        summary,
        docs_payload={"results": [{"path": text, "matched_keywords": [text], "preview": text}] * count},
        indicators_payload={"indicators": [{"type": "url", "value": text, "count": 1, "matched_rules": [text]}] * count},
    )


def _section(markdown: str, heading: str) -> str:
    return markdown.split(f"### {heading}\n", 1)[1].split("\n#", 1)[0]


def test_evidence_text_adds_no_line_of_its_own() -> None:
    clean, forged = _report(1), _report(1, FORGED)

    assert len(forged.split("\n")) == len(clean.split("\n"))
    assert "## Forged" not in forged.split("\n")
    skeletons = [[(type(block).__name__, len(getattr(block, "rows", ()))) for block in read_report(text).blocks] for text in (clean, forged)]
    assert skeletons[0] == skeletons[1]


def test_every_shortened_list_says_how_many_rows_it_leaves_out() -> None:
    markdown = _report(25)

    for heading in ("침해 지표 일치", "검색어가 나온 문서", "증거에 나온 주소", "비교 결과"):
        section = _section(markdown, heading)
        assert section.count("\n| ") == 11, heading
        assert "그 밖에 15건이 더 있습니다." in section, heading


def test_a_users_own_documents_come_before_installed_ones() -> None:
    root = "D:/out/_e01/fs"
    paths = ["Program Files/dotnet/LICENSE.txt", "Windows/a.zip::b.txt", "Users/kim/AppData/Local/x/notes.json", "Users/kim/Desktop/계약.docx", "Data/list.csv"]
    summary = {
        "source": {"type": "e01", "source_path": "D:/e/disk.E01", "analysis_root": root},
        "root": "D:/e/disk.E01", "output_dir": "D:/out", "disclosures": {},
    }
    results = [{"path": f"{root}/{path}", "matched_keywords": ["x"], "preview": "x"} for path in paths]
    section = _section(build_run_report(summary, docs_payload={"results": results}), "검색어가 나온 문서")
    order = [next(name for name in ("계약", "list", "notes", "LICENSE", "a.zip") if name in line) for line in section.splitlines() if line.startswith("| `")]
    assert order == ["계약", "list", "notes", "LICENSE", "a.zip"]
    assert "뒤에 적었습니다" in section


@pytest.mark.parametrize(("own", "installed"), [
    ("Windows.old/Users/kim/Documents/계약.docx", "Windows.old/Windows/readme.txt"),
    ("C/Users/kim/Desktop/계약.docx", "C/Program Files/dotnet/LICENSE.txt"),
    ("home/kim/계약.docx", "usr/share/doc/bash/README.txt"),
])
def test_the_reading_order_knows_moved_disks_and_other_systems(own: str, installed: str) -> None:
    assert _reading_order(f"disk.E01 › /{own}") < _reading_order(f"disk.E01 › /{installed}")
    assert _reading_order(own.replace("/", "\\")) == 0


def test_complete_lists_claim_no_omission() -> None:
    assert "더 있습니다" not in _report(2)
