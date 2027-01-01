"""A hive bin whose cell list breaks off is told as not searched for deleted cells."""

from __future__ import annotations

import os
import struct
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from rapidtriage.artifacts.windows.registry.provider import WindowsRegistryProvider
from rapidtriage.artifacts.windows.registry_engine import load_registry_extension
from tests.registry_hive_gen import GenKey, RegfBuilder

ENGINES = ["python", *(["rust"] if load_registry_extension()[0] is not None else [])]


class BrokenBinTests(unittest.TestCase):
    def hive_row(self, *, broken: bool, engine: str) -> tuple[dict[str, object], int]:
        builder = RegfBuilder()
        root = builder.nk(GenKey("ROOT"), 0, root=True)
        cell = builder.cells.alloc(b"\0" * 12, free=True)
        builder.nk(GenKey("OldKey"), root, free=True)
        builder.nk = lambda *args, **kwargs: root  # type: ignore[method-assign]
        blob = bytearray(builder.build(GenKey("ROOT")))
        if broken:
            struct.pack_into("<i", blob, 4096 + cell, 0)
        with tempfile.TemporaryDirectory() as tmp, unittest.mock.patch.dict(os.environ, {"RAPIDTRIAGE_REGISTRY_ENGINE": engine}):
            hive = Path(tmp, "Windows/System32/config/SOFTWARE")
            hive.parent.mkdir(parents=True)
            hive.write_bytes(blob)
            collected = list(WindowsRegistryProvider().collect(Path(tmp)))
            self.assertNotIn("collection-error", {row.artifact_type for row in collected})
            rows = [row.details for row in collected if row.artifact_type == "registry-hive"]
        return rows[0], 4096 + cell

    def test_unread_rest_of_a_bin_is_a_loss(self) -> None:
        for engine in ENGINES:
            with self.subTest(engine=engine):
                row, offset = self.hive_row(broken=True, engine=engine)
                self.assertEqual(row["hive_completeness_status"], "incomplete")
                (loss,) = row["hive_completeness"]["loss_locations"]
                self.assertEqual((loss["kind"], loss["unread_hbins"], loss["first_unread_offset"]), ("cell-walk-break", 1, offset))
                self.assertEqual(loss["unread_bytes"], 8192 - offset)
                self.assertNotEqual(row["key_tree_status"], "partial")
                self.assertEqual(self.hive_row(broken=False, engine=engine)[0]["hive_completeness_status"], "complete")


if __name__ == "__main__":
    unittest.main()
