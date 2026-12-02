import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem import (
    collect_ads_stream_artifacts,
    collect_recovered_ads_artifacts,
)
from rapidtriage.core.extraction_failures import (
    ADS_MAP_NAME,
    E01_EXTRACT_DIR_NAME,
    E01_STAGE_STATUS_NAME,
)
from tests.carving_r3_fixtures import pe
from tests.triage_cases import collector_rule_hits, run_case
from tests.triage_cases.ntfs import fs_row


class AdsExecutableCollectorTests(unittest.TestCase):
    def test_pe_signatures_in_named_streams(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp)
            root = stage / E01_EXTRACT_DIR_NAME
            root.mkdir()
            (stage / E01_STAGE_STATUS_NAME).write_text("{}", encoding="utf-8")
            streams = {
                "data": pe(),
                "Zone.Identifier.backup": pe(),
                # FIX-235 review: an MZ label alone was a false positive in both names.
                "data-label": b"MZsynthetic",
                "Zone.Identifier.backup-label": b"MZsynthetic",
                "stub.exe": b"plain text",
                "config": b"%PDF-1.0",
            }
            entries = []
            for index, (name, content) in enumerate(streams.items()):
                recovered = stage / f"{index}.bin"
                recovered.write_bytes(content)
                entries.append({
                    "status": "recovered",
                    "recovered_path": str(recovered),
                    "host_relative_path": "note.txt",
                    "stream_name": name,
                    "size": len(content),
                })
            (stage / ADS_MAP_NAME).write_text(json.dumps({"streams": entries}), encoding="utf-8")
            records = list(collect_recovered_ads_artifacts(root))
            # An exported Zone.Identifier is also an ADS candidate, even with an MZ header.
            (root / "note.txt.Zone.Identifier").write_bytes(b"MZsynthetic")
            records.extend(collect_ads_stream_artifacts(root))
            self.assertCountEqual(
                [record.details["stream_name"] for record in records], [*streams, "Zone.Identifier"]
            )
            hits = collector_rule_hits(records, "ntfs.ads_executable")
            self.assertEqual({records[index].details["stream_name"] for index in hits}, {"data", "Zone.Identifier.backup"})

    def test_sparse_ads_records_require_pe_evidence(self):
        rows = [
            # FIX-235 review: neither a family label nor an MZ prefix proves a PE.
            fs_row("ads-stream-candidate", "note.txt:data", stream_family="embedded-windows-pe"),
            fs_row("ads-stream-candidate", "note.txt:data", signature_hex="4d5a"),
            fs_row("ads-stream-candidate", "note.txt:data", stream_family="executable-or-script-stream"),
        ]
        hits, expected, summary = run_case({"rows": rows, "flagged": []}, "ntfs.ads_executable")
        self.assertFalse(summary["rule_errors"])
        self.assertEqual(hits, expected)
