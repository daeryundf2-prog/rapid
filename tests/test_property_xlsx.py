"""Extract shared strings from the search corpus and resolve their worksheet indices (PR #154)."""

import inspect
import tempfile
import unittest
import zipfile
from pathlib import Path
from string import ascii_uppercase
from xml.sax.saxutils import escape

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.core import docs


def write_workbook(path, strings, indices):
    rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    shared = "".join(f"<si><t>{escape(value)}</t></si>" for value in strings)
    cells = "".join(f'<c r="{col}1" t="s"><v>{index}</v></c>' for col, index in zip(ascii_uppercase, indices))
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("xl/sharedStrings.xml", f"<sst>{shared}</sst>")
        archive.writestr("xl/workbook.xml", f'<workbook xmlns:r="{rel}"><sheets>'
                         '<sheet name="Data" sheetId="1" r:id="s1"/></sheets></workbook>')
        archive.writestr("xl/_rels/workbook.xml.rels", '<Relationships>'
                         f'<Relationship Id="s1" Type="{rel}/worksheet" Target="sheets/data.xml"/>'
                         '</Relationships>')
        archive.writestr("xl/sheets/data.xml", f"<worksheet><sheetData><row>{cells}</row></sheetData></worksheet>")


@st.composite
def shared_strings(draw):
    codes = draw(st.binary(min_size=2, max_size=7))
    alphabet = "aZ가0&<>"
    return [f"{index}-{alphabet[value % len(alphabet)]}{value}" for index, value in enumerate(codes)]


class XlsxSharedStringProperties(unittest.TestCase):
    @settings(max_examples=20, derandomize=True, database=None)
    @given(shared_strings())
    def test_unused_strings_remain_searchable(self, strings):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "table.xlsx"
            write_workbook(path, strings, [])
            self.assertEqual(docs.extract_text(path, "xlsx").split(), strings)

    @unittest.skipUnless("include_layout" in inspect.signature(docs.extract_redacted_text).parameters,
                         "PR #154 resolves cell text through workbook relationships")
    @settings(max_examples=26, derandomize=True, database=None)
    @given(shared_strings(), st.binary(min_size=1, max_size=9))
    def test_cell_references_choose_values_independently_of_table_order(self, strings, references):
        # Reserve the final entry as an orphan. Repeated indices are valid distinct cells.
        indices = [reference % (len(strings) - 1) for reference in references]
        values = [strings[index] for index in indices]
        # WHY: Only search compacts repeated shared-string evidence; preview still lists every address.
        searchable = list(dict.fromkeys(values))
        cells = [f"{col}1: {value}" for col, value in zip(ascii_uppercase, values)]
        shuffled = list(reversed(strings))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "table.xlsx"
            for table in (strings, shuffled):
                write_workbook(path, table, [table.index(value) for value in values])
                unused = [value for value in table if value not in values]
                self.assertEqual(docs.extract_text(path, "xlsx").split(), searchable + unused)
                preview, _ = docs.extract_redacted_text(path, "xlsx", include_layout=True)
                self.assertIn("\t".join(cells), preview.splitlines())
