"""Raising a parser version alone changes no evidence value, so a mark has to stay on every row of every collector."""

from __future__ import annotations

import contextlib
import json
import sys
import tempfile
import unittest
import zipfile
from collections import Counter
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import artifact_collectors
from rapidtriage.artifacts.cloud import provider_strategy
from tests import ntfs_synthetic as synth
from tests.test_rapidtriage_cloud_export import write_cloud_export_fixtures
from tests.test_reread_rows import follow
from tests.windows_artifact_fixtures import build_windows_artifact_fixture

MAIL = "From a@example.com Mon Jan  1 00:00:00 2024\nFrom: a@example.com\nTo: b@example.com\nSubject: {0}\nDate: Mon, 01 Jan 2024 0{0}:00:00 +0000\nMessage-ID: <{0}@example.com>\n\nbody {0}\n\n"


def build_evidence(root: Path) -> None:
    build_windows_artifact_fixture(root)
    top = synth.reference(5, 5)
    specs = [synth.MftSpec(5, sequence=5, directory=True, names=[(".", 3, top)])]
    specs += [synth.MftSpec(number, names=[(f"file{number}.txt", 1, top)]) for number in range(24, 30)]
    (root / "$MFT").write_bytes(synth.build_mft(specs))
    with zipfile.ZipFile(root / "takeout-20240101T000000Z-001.zip", "w") as archive:
        archive.writestr("Takeout/Mail/All mail.mbox", "".join(MAIL.format(number) for number in range(1, 4)))
        activity = [{"header": "Search", "title": f"Searched for {word}", "time": f"2024-01-0{day}T00:00:00Z"} for day, word in enumerate("abc", 1)]
        archive.writestr("Takeout/My Activity/Search/MyActivity.json", json.dumps(activity))


def raised_versions(stack: contextlib.ExitStack) -> int:
    """Every parser version constant the loaded collectors hold, with a new value."""
    count = 0
    for name, module in list(sys.modules.items()):
        if module is None or not name.startswith("rapidtriage.artifacts"):
            continue
        for field, value in list(vars(module).items()):
            if field.endswith("PARSER_VERSION") and isinstance(value, str):
                stack.enter_context(mock.patch.object(module, field, f"{value}-next"))
                count += 1
    return count


class ParserVersionMarkTests(unittest.TestCase):
    def test_every_row_keeps_its_mark_when_only_the_parser_versions_are_raised(self) -> None:
        def rows() -> dict[tuple[str, str, str], list[dict[str, object]]]:
            found: dict[tuple[str, str, str], list[dict[str, object]]] = {}
            for kind, collector in artifact_collectors().items():
                for record in collector.collect(root):
                    row = json.loads(json.dumps(record.to_dict(), default=str))
                    found.setdefault((kind, row["artifact_type"], row["path"]), []).append(row["details"])
            return found

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            build_evidence(root)
            old = rows()
            with contextlib.ExitStack() as stack:
                self.assertGreater(raised_versions(stack), 50)
                new = rows()
        self.assertEqual(old.keys(), new.keys())
        lost: Counter[tuple[str, str]] = Counter()
        for (kind, artifact_type, path), details in old.items():
            followed = follow(details, new[kind, artifact_type, path], kind=artifact_type)
            lost[kind, artifact_type] += sum(followed.get(place) != place for place in range(len(details)))
        self.assertEqual({name: count for name, count in lost.items() if count}, {})
        for kind in ("windows-execution", "cloud-export", "windows-filesystem", "windows-search-index"):
            self.assertIn(kind, {name for name, _type in lost})

    def test_cloud_rows_keep_their_mark_when_only_the_import_strategy_of_the_program_changed(self) -> None:
        """An earlier build stated no expected fields and no open checks; the hashes over its manifests differ with them."""
        strategy_of = provider_strategy.mapping_field

        def without_checks(details: dict[str, object], name: str) -> dict[str, object]:
            found = dict(strategy_of(details, name))
            if name == "cloud_provider_strategy_profile":
                found.update(expected_row_pivots=[], blockers=[])
            return found

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            build_evidence(root)
            write_cloud_export_fixtures(root)
            for name in ("Apple", "Microsoft 365"):
                with zipfile.ZipFile(root / f"{'icloud' if name == 'Apple' else 'm365'}-export.zip", "w") as archive:
                    for path in sorted((root / name).rglob("*.json")):
                        archive.write(path, path.relative_to(root))
            collector = artifact_collectors()["cloud-export"]
            new = [record.to_dict() for record in collector.collect(root)]
            with mock.patch.object(provider_strategy, "mapping_field", without_checks):
                old = [record.to_dict() for record in collector.collect(root)]
        exports = {field.removesuffix("_parser_manifest_hash") for row in new for field in row["details"] if field.endswith("_parser_manifest_hash")}
        self.assertEqual(exports, {"google_takeout", "icloud_export", "m365_export"})
        self.assertIn("cloud-export-archive", {row["artifact_type"] for row in new})
        for group in sorted({(row["artifact_type"], row["path"]) for row in old}):
            with self.subTest(group):
                before, after = ([json.loads(json.dumps(row["details"], default=str)) for row in rows if (row["artifact_type"], row["path"]) == group] for rows in (old, new))
                self.assertNotEqual(before, after)
                self.assertEqual(follow(before, after, kind=group[0]), {place: place for place in range(len(before))})


if __name__ == "__main__":
    unittest.main()
