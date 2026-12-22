"""A queued request consumes the revision its submitter approved."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app.models import RunCreateRequest
from rapidtriage.api.app.routes_runs import check_retry_paths, run_request_from_body
from rapidtriage.core.jobs import RunJob, RunJobStore, RunRequest, execute_run_request


class ApprovedFileTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()

    def approve(self, **options):
        body = RunCreateRequest(root=str(self.evidence), output_dir=str(self.root / "output"),
                                mode="fraud", read_only=True, **options)
        request = run_request_from_body(body)
        return RunRequest.from_dict(json.loads(json.dumps(request.to_dict())))

    def test_rule_replacement_after_approval_is_refused_before_parsing(self):
        path = self.evidence / "rules.json"
        path.write_text('{"rules":[{"id":"original","keywords":["one"]}]}', encoding="utf-8")
        request = self.approve(rules=str(path))
        replacement = self.evidence / "revision"
        replacement.write_bytes(path.read_bytes())
        replacement.replace(path)
        store = RunJobStore(state_path=self.root / "jobs.json")
        with patch("rapidtriage.core.jobs.execution.run_triage_mode") as run:
            job = store.submit(request)
            with self.assertRaisesRegex(OSError, "changed"):
                store.completion_future(job.run_id).result(timeout=10)
            run.assert_not_called()
        recorded = RunJobStore(state_path=store.state_path).get(job.run_id)
        self.assertEqual(recorded.status, "failed")
        self.assertIn(str(path), recorded.error)

    def test_single_feed_replacement_after_approval_is_refused(self):
        path = self.evidence / "feed.sha256"
        path.write_text(hashlib.sha256(b"example").hexdigest(), encoding="utf-8")
        request = self.approve(known_good_hash_feeds=[str(path)])
        replacement = self.evidence / "revision"
        replacement.write_bytes(path.read_bytes())
        replacement.replace(path)
        with self.assertRaisesRegex(OSError, "changed"):
            execute_run_request(request)
        self.assertFalse(list((self.root / "output").rglob("*.sha256")))

    def test_retry_carries_original_file_approval(self):
        from fastapi import HTTPException

        path = self.evidence / "feed.sha256"
        path.write_text("0" * 64, encoding="utf-8")
        request = self.approve(known_good_hash_feeds=[str(path)])
        job = RunJob(run_id="synthetic", request=request, status="failed")
        self.assertEqual(check_retry_paths(job, resume=False).approved_inputs, request.approved_inputs)
        path.write_text("updated", encoding="utf-8")
        with self.assertRaises(HTTPException) as refused:
            check_retry_paths(job, resume=True)
        self.assertIn("changed", refused.exception.detail)
