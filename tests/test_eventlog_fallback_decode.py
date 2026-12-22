"""Records the chunk decoder rejects: token scan plus the chunk's own template definition."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog import collect_native_evtx_events
from tests.evtx_engine_corpus import BASE_TIME, CHUNK_SIZE, file_bytes, filetime, undecodable_chunk

WHEN = filetime(BASE_TIME)


def event_details(blob: bytes) -> list[dict[str, object]]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "Application.evtx"
        path.write_bytes(blob)
        return [row.details for row in collect_native_evtx_events(path, structure_rows=False)]


class TemplateCacheScopeTests(unittest.TestCase):
    def test_template_at_the_same_offset_of_another_chunk_is_not_reused(self) -> None:
        first, second, third = (
            undecodable_chunk(record_id, WHEN, channel) for record_id, channel in ((1, "Alpha"), (2, "Bravo"), (3, "Delta"))
        )
        without_header = bytes(8)
        layouts = {
            "chunks": [first, second, third],
            "slot without a chunk header first": [without_header + first[8:], second, third],
            "slot without a chunk header between": [first, without_header + second[8:], third],
        }
        for layout, chunks in layouts.items():
            with self.subTest(layout=layout):
                self.assertTrue(all(len(chunk) == CHUNK_SIZE for chunk in chunks))
                rows = event_details(file_bytes(chunks))
                self.assertEqual({row["evtx_decoder_version"] for row in rows}, {"legacy-token-scan"})
                self.assertEqual(
                    [(row["record_id"], row["channel"]) for row in rows], [("1", "Alpha"), ("2", "Bravo"), ("3", "Delta")]
                )


if __name__ == "__main__":
    unittest.main()
