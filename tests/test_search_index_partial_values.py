"""Queries over small synthetic runs with partial or unusual recorded values."""

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import Budget, QueryRequest, run_query
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME


class PartialValueTests(unittest.TestCase):
    def run_dir(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(tmp.name)

    def query_rows(self, root, outputs):
        build_search_index(root, {"output_dir": str(root), "outputs": {k: str(p) for k, p in outputs.items()}})
        index = root / INDEX_FILE_NAME
        meta = index_meta(index)
        return lambda q: run_query(index, meta, QueryRequest(q=q), budget=Budget(15))["rows"]

    def test_drive_queries_keep_namespace_paths_but_not_another_drive(self):
        root = self.run_dir()
        output = root / "files.json"
        paths = [prefix + r"\부서\문서.txt" for prefix in (r"\??\C:", r"\\?\C:", r"\\.\C:", "C:", "", r"\\?\D:", r"C:\임시")]
        output.write_text(json.dumps({"candidates": [{"path": path, "name": "문서.txt"} for path in paths]}), encoding="utf-8")
        query = self.query_rows(root, {"files": output})
        for term in (r"path:C:\부서", r"under:C:\부서", r"path:\\?\C:\부서", r"under:\??\C:\부서"):
            self.assertEqual({row["path"] for row in query(term)}, set(paths[:5]), term)

        for term in ("path:C:", "under:C:", r"path:C:\*"):
            self.assertEqual({row["path"] for row in query(term)}, set(paths) - {paths[5]}, term)

    def test_drive_queries_find_the_drive_folders_of_a_collection(self):
        root = self.run_dir()
        output = root / "files.json"
        in_c = ["/C/Users/kim/a.txt", "/C:/Users/kim/b.txt", "/HOST1/C/Users/kim/c.txt", "/uploads/auto/C%3A/Users/kim/d.txt",
                "/PC2/uploads/ntfs/%5C%5C.%5CC%3A/Users/kim/e.txt"]
        in_d = ["/D/Users/kim/f.txt", "/uploads/auto/D%3A/Users/kim/g.txt"]
        # WHY: an evidence folder named with one letter in a mounted volume is no drive, whatever lies in it.
        other = ["/Users/C/Users/kim/h.txt", "/srv/share/C/Users/kim/i.txt"]
        output.write_text(
            json.dumps({"candidates": [{"path": path, "name": path[-5:]} for path in [*in_c, *in_d, *other]]}), encoding="utf-8"
        )
        query = self.query_rows(root, {"files": output})
        for term, expected in (
            (r"path:C:\Users\kim", in_c), (r"under:C:\Users\kim", in_c), (r"path:D:\Users\kim", in_d), (r"path:C:\Users\kim\a.txt", in_c[:1]),
            (r"path:C:\Users\*\c.txt", in_c[2:3]),
        ):
            self.assertEqual({row["path"] for row in query(term)}, set(expected), term)

    def test_large_size_stays_with_its_file_without_losing_neighbors(self):
        root = self.run_dir()
        output = root / "files.json"
        sizes = [0, "17", 37, None, 2**63 - 1]
        def index(values):
            output.write_text(json.dumps({"command": "files", "candidates": [
                {"path": f"/ev/f{i}.bin", "size": size} for i, size in enumerate(values)
            ]}), encoding="utf-8")
            return self.query_rows(root, {"files": output})("ext:bin")

        def observed(rows):
            return {row["path"]: row["size"] for row in rows}
        expected = {f"/ev/f{i}.bin": int(v) if v is not None else None for i, v in enumerate(sizes)}
        self.assertEqual(observed(index(sizes)), expected)
        rows = index([*sizes, 2**63, 7])
        self.assertEqual(observed(rows), {**expected, "/ev/f5.bin": None, "/ev/f6.bin": 7})
        fields = next(row["fields"] for row in rows if row["path"] == "/ev/f5.bin")
        self.assertEqual(fields["size_raw"], str(2**63))
        self.assertEqual(fields["size_status"], "outside-integer-range")
