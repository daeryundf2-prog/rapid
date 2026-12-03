"""Check the generation of evidence bytes, independently of the provider's hash implementation."""

import csv
import hashlib
import io
import json
import os
import tempfile
import unittest
from collections.abc import Callable, Iterable
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.mobile.collector import collect_mobile_export
from rapidtriage.artifacts.windows.filesystem import WindowsFilesystemProvider
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.native_engines import ENGINES


@dataclass(frozen=True)
class Export:
    name: str
    columns: tuple[str, ...]
    values: tuple[str, ...]
    collect: Callable[[Path], Iterable[ArtifactRecord]]
    artifact_type: str
    field: str

    def payload(self, generation):
        rows = [dict(zip(self.columns, (v.format(marker=f"{generation}{i}") for v in self.values)))
                for i in (1, 2)]
        if self.name.endswith(".csv"):
            text = io.StringIO(newline="")
            writer = csv.DictWriter(text, fieldnames=self.columns)
            writer.writeheader()
            writer.writerows(rows)
            return text.getvalue().encode()
        if self.name.endswith(".json"):
            return json.dumps(rows).encode()
        return "\n".join(json.dumps(row) for row in rows).encode()


def filesystem_export(path):
    return WindowsFilesystemProvider().collect(path.parent)


MOBILE = Export("Messages.csv", ("Service", "Body"), ("SMS", "{marker}"),
                collect_mobile_export, "mobile-message", "message_text")
MFT = tuple(
    Export(f"MFT.{suffix}", ("EntryNumber", "FullPath"), ("1", "{marker}"),
           filesystem_export, "mft-record", "file_path")
    for suffix in ("csv", "json", "jsonl")
)


class SwappableFile:
    """A logical path with two immutable backing files, including on hosts without symlink privileges.

    Real OS handles keep reading the generation they opened. Subsequent opens, stat and canonical
    path resolution follow the current generation, like a directory entry retargeted by rename.
    """

    def __init__(self, root, export, *, canonical_alias):
        self.path = root / "source" / export.name
        self.path.parent.mkdir()
        self.path.touch()  # visible in the provider's actual directory traversal
        self.versions = {}
        self.sha256 = {}
        for generation in ("a", "b"):
            backing = root / generation / export.name
            backing.parent.mkdir()
            payload = export.payload(generation)
            backing.write_bytes(payload)
            self.sha256[generation] = hashlib.sha256(payload).hexdigest()
            self.versions[generation] = backing
        self.canonical_alias = canonical_alias
        self.generation = "a"
        self.opens = 0

    def published_path(self, generation):
        return str(self.versions[generation] if self.canonical_alias else self.path)

    def mount(self, stack, *, after_first_open=False):
        original_open, original_stat, original_resolve = Path.open, Path.stat, Path.resolve

        def open_file(path, *args, **kwargs):
            target = self.versions[self.generation] if path == self.path else path
            handle = original_open(target, *args, **kwargs)
            if target in self.versions.values():
                self.opens += 1
                if after_first_open and self.opens == 1:
                    self.generation = "b"
            return handle

        def stat_file(path, *args, **kwargs):
            return original_stat(self.versions[self.generation] if path == self.path else path, *args, **kwargs)

        def resolve_file(path, *args, **kwargs):
            if path == self.path and self.canonical_alias:
                return self.versions[self.generation]
            return original_resolve(path, *args, **kwargs)

        stack.enter_context(patch.object(Path, "open", open_file))
        stack.enter_context(patch.object(Path, "stat", stat_file))
        stack.enter_context(patch.object(Path, "resolve", resolve_file))


def collect_generations(case, export, moment):
    """Return only semantic violations. Setup, exceptions and missing control rows fail normally."""
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        source = SwappableFile(Path(tmp).resolve(), export, canonical_alias=export is MOBILE)
        source.generation = "b" if moment == "stable_b" else "a"
        stack.enter_context(patch.dict(os.environ, {spec.env_var: "python" for spec in ENGINES}))
        source.mount(stack, after_first_open=moment == "after_open")
        observations = []
        all_rows = []
        for row in export.collect(source.path):
            all_rows.append(row)
            if row.artifact_type == export.artifact_type:
                marker = row.details[export.field]
                digest = row.details["source_hashes"]["sha256"]
                observations.append((marker, digest, row.path, row.details["source_path"]))
                if moment == "after_row" and len(observations) == 1:
                    source.generation = "b"

        # Stable fixtures establish the exact row count and field mapping. In the race the
        # collector may legitimately stop emitting derived rows after detecting the change.
        if moment.startswith("stable"):
            case.assertEqual([r[0] for r in observations], [source.generation + i for i in ("1", "2")])
        if moment == "after_row":
            case.assertTrue(observations, "the generator never reached the row-boundary hook")
        elif moment == "after_open":
            case.assertGreater(source.opens, 0, "the open hook did not run")
        case.assertEqual(source.generation, "a" if moment == "stable_a" else "b")

        case.assertTrue(
            observations or any("changed" in str(row.details.get("reason", "")).lower() for row in all_rows),
            "collector returned neither evidence nor an explanation for the changed file",
        )
        allowed = {
            (generation + i, source.sha256[generation], source.published_path(generation),
             source.published_path(generation))
            for generation in ("a", "b") for i in ("1", "2")
        }
        mismatches = [obs for obs in observations if obs not in allowed]
        if export is MOBILE:
            # Summary rows have no per-message marker. Their hash must still match both paths.
            for row in all_rows:
                if row.artifact_type not in ("mobile-export-source", "mobile-correlation-summary"):
                    continue
                citation = (row.details["source_hashes"]["sha256"], row.path, row.details["source_path"])
                if citation not in {obs[1:] for obs in allowed}:
                    mismatches.append(citation)
        return mismatches


class ExportSnapshotTests(unittest.TestCase):
    def test_uninterrupted_exports_bind_rows_to_their_source(self):
        for export in (MOBILE, *MFT):
            for moment in ("stable_a", "stable_b"):
                with self.subTest(export=export.name, moment=moment):
                    self.assertEqual(collect_generations(self, export, moment), [])


def snapshot_case(export, moment):
    class ExportRace(unittest.TestCase):
        def setUp(self):
            self.mismatches = collect_generations(self, export, moment)

        def test_citations(self):
            self.assertEqual(self.mismatches, [])

    if export is MOBILE or moment == "after_row":
        # #212 review: mixed generations on unindexed collection.
        ExportRace.test_citations = unittest.expectedFailure(ExportRace.test_citations)
    name = f"Test{export.name.replace('.', '_')}_{moment}"
    ExportRace.__name__ = ExportRace.__qualname__ = name
    return ExportRace


for _export in (MOBILE, *MFT):
    for _moment in ("after_row", "after_open"):
        _case = snapshot_case(_export, _moment)
        globals()[_case.__name__] = _case
del _case
