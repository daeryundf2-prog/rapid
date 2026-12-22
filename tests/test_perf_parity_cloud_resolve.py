from __future__ import annotations

import dataclasses
import inspect
import json
import os
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import cloud
from tests.test_rapidtriage_cloud_export import write_cloud_export_fixtures

NEW_LINE = "    resolved_source_path = str(path.resolve())\n"


def old_build_record_factory():
    """Rebuild the pre-change build_record: path.resolve() re-evaluated at every use site."""
    source = textwrap.dedent(inspect.getsource(cloud.build_record))
    assert NEW_LINE in source
    source = source.replace(NEW_LINE, "", 1).replace("resolved_source_path", "str(path.resolve())")
    namespace = dict(vars(cloud.records))
    exec(compile(source, cloud.records.__file__, "exec"), namespace)  # noqa: S102 - rebuilds verbatim pre-change code
    return namespace["build_record"]


def collect_serialized(root: Path) -> str:
    rows = [dataclasses.asdict(record) for record in cloud.CloudExportProvider().collect(root)]
    return json.dumps(rows, sort_keys=True, default=str)


def write_location_rows(path: Path, count: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "locations": [
                    {
                        "timestampMs": str(1714093200000 + index * 1000),
                        "latitudeE7": 374220000 + index,
                        "longitudeE7": -1220840575 - index,
                        "accuracy": 12,
                        "source": "GPS",
                    }
                    for index in range(count)
                ]
            }
        ),
        encoding="utf-8",
    )


class CloudResolveParityTests(unittest.TestCase):
    def assert_parity(self, root: Path) -> None:
        new = collect_serialized(root)
        with mock.patch.object(cloud.collection, "build_record", old_build_record_factory()):
            old = collect_serialized(root)
        self.assertGreater(len(json.loads(new)), 0)
        self.assertEqual(old, new)

    def test_fixture_tree_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "Case"
            write_cloud_export_fixtures(root)
            write_location_rows(root / "Takeout" / "Location History" / "Records.json", 25)
            with zipfile.ZipFile(root / "takeout-001.zip", "w") as archive:
                archive.writestr(
                    "Takeout/Location History/Records.json",
                    json.dumps({"locations": [{"timestampMs": "1714093200000", "latitudeE7": 1, "longitudeE7": 2}]}),
                )
            self.assert_parity(root)

    def test_symlinked_paths_and_odd_casing_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            base = Path(tmp_dir)
            outside = base / "outside" / "Records.json"
            write_location_rows(outside, 5)
            root = base / "case"
            history = root / "Takeout" / "Location History"
            write_location_rows(history / "Records.json", 3)
            write_location_rows(history / "RECORDS-2.JSON", 2)
            os.symlink(outside, history / "escape.json")
            os.symlink(history / "Records.json", history / "alias.json")
            (root / "Takeout" / "ARCHIVE_BROWSER.HTML").write_text("<html></html>", encoding="utf-8")
            self.assert_parity(root)


if __name__ == "__main__":
    unittest.main()
