from __future__ import annotations

import subprocess
import sys
import unittest

from rapidtriage.core.process_bounds import (
    CHILD_TIMEOUT_EXIT_CODE,
    child_process_boundary_profile,
    run_bounded_command,
)


class ChildProcessBoundaryTests(unittest.TestCase):
    def test_bounded_runner_completes_normal_command(self) -> None:
        result = run_bounded_command([sys.executable, "-c", "print('ok')"], timeout_seconds=30)
        self.assertEqual(result.returncode, 0)
        self.assertIn("ok", result.stdout)

    def test_bounded_runner_times_out_without_raising(self) -> None:
        result = run_bounded_command(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            timeout_seconds=1,
        )
        self.assertEqual(result.returncode, CHILD_TIMEOUT_EXIT_CODE)
        self.assertIn("timed out", result.stderr)

    def test_a_stopped_tool_keeps_what_it_printed(self) -> None:
        script = "import sys, time; sys.stdout.buffer.write(bytes([255]) + b' a.txt'); sys.stdout.flush(); time.sleep(60)"
        result = run_bounded_command([sys.executable, "-c", script], timeout_seconds=2)
        self.assertEqual(result.returncode, CHILD_TIMEOUT_EXIT_CODE)
        self.assertTrue(result.stdout.endswith(" a.txt"), result.stdout)

    def test_output_in_another_encoding_does_not_raise(self) -> None:
        script = "import sys; sys.stderr.buffer.write(bytes([255]) + b' a.txt')"
        self.assertTrue(run_bounded_command([sys.executable, "-c", script]).stderr.endswith(" a.txt"))

    def test_boundary_profile_does_not_claim_sandboxing(self) -> None:
        profile = child_process_boundary_profile()
        self.assertIs(profile["hostile_evidence_sandboxed"], False)
        self.assertIs(profile["commercial_claim_allowed"], False)
        self.assertFalse(profile["enforced"]["shell"])
        if profile["platform_posix"]:
            self.assertGreater(profile["enforced"]["rlimit_cpu_seconds"], 0)
            self.assertGreater(profile["enforced"]["rlimit_fsize_bytes"], 0)
        self.assertIn("filesystem_isolation", profile["not_enforced"])
        self.assertIn("network_isolation", profile["not_enforced"])

    def test_default_runners_use_bounded_runner(self) -> None:
        from rapidtriage.core import archive_image, disk_image, e01, virtual_disk

        for module in (e01, disk_image, virtual_disk, archive_image):
            result = module.default_runner([sys.executable, "-c", "print('bounded')"])
            self.assertIsInstance(result, subprocess.CompletedProcess)
            self.assertEqual(result.returncode, 0)
            self.assertIn("bounded", result.stdout)


if __name__ == "__main__":
    unittest.main()
