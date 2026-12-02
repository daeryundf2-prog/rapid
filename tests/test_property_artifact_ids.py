"""Artifact identity stays tied to the evidence across runs and decoder choices (#124, #128)."""

import unittest

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.core import artifact_store

ENGINE_KEYS = st.builds(
    "native_{}_engine{}".format,
    st.sampled_from(("evtx", "registry", "mft", "usn", "e01_extract", "memscan")),
    st.sampled_from(("", "_requested", "_fallback_reason")),
)


class ArtifactIdentityProperties(unittest.TestCase):
    def stored_rows(self, details):
        payload = artifact_store.attach_artifact_record_contracts(
            {"artifacts": [{"artifact_type": "eventlog-event", "path": "sample.evtx", "details": row} for row in details]},
            kind="eventlog", root=".", include_fields=False,
        )
        self.assertEqual(payload["artifact_record_contract"]["artifact_id_scheme"], "content-sha256-v3")
        return payload["artifacts"]

    @settings(max_examples=45, derandomize=True, database=None)
    @given(key=ENGINE_KEYS, value=st.integers(0, 1000), copies=st.integers(2, 5))
    def test_engine_and_position_changes_preserve_ids_but_nested_evidence_matters(self, key, value, copies):
        original = {"event_data": {key: value}, key: "python", "source_index": 0}
        replay = {key: "rust", "source_index": 10, "event_data": {key: value}}
        other = {**replay, "event_data": {key: value + 1}}
        original_ids = [row["artifact_record"]["artifact_id"] for row in self.stored_rows([original] * copies)]
        other_id, *replayed_ids = [
            row["artifact_record"]["artifact_id"] for row in self.stored_rows([other] + [replay] * copies)
        ]
        self.assertEqual(replayed_ids, original_ids)
        self.assertEqual(len(set(original_ids)), copies)
        self.assertNotIn(other_id, original_ids)

    @settings(max_examples=25, derandomize=True, database=None)
    @given(key=ENGINE_KEYS, copies=st.integers(1, 5), event=st.integers(1, 65535))
    def test_rekey_preserves_duplicate_identity_under_both_schemes(self, key, copies, event):
        def mappings(engine):
            rows = self.stored_rows([{"event_id": event, key: engine}] * copies)
            entries = list(artifact_store.rekey_artifact_ids(rows))
            v2 = [entry["content-sha256-v2"] for entry in entries]
            v3 = [entry["content-sha256-v3"] for entry in entries]
            self.assertEqual(v3, [row["artifact_record"]["artifact_id"] for row in rows])
            self.assertEqual(len(set(v2)), copies)
            self.assertEqual(len(set(v3)), copies)
            return v2, v3

        old_a, new_a = mappings("python")
        old_b, new_b = mappings("rust")
        self.assertTrue(set(old_a).isdisjoint(old_b))
        self.assertEqual(new_a, new_b)
