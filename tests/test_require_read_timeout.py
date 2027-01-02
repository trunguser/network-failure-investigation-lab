import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from evidence_correlation import correlate, evaluate_policy, load_socket_report


class ReadTimeoutPolicyTests(unittest.TestCase):
    def test_identical_handshake_distinct_socket_results(self):
        root = Path(__file__).parent / "fixtures"
        report = load_socket_report((root / "read-timeout.json").read_text())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            for outcome in ("timeout", "closed", "not_attempted"):
                report["response_timeout_count"] = int(outcome == "timeout")
                report["observations"][0].update(
                    response_outcome=outcome,
                    response_elapsed_ms=None if outcome == "not_attempted" else 99.9,
                )
                path.write_text(json.dumps(report))
                run = subprocess.run([
                    sys.executable, "evidence_correlation.py", str(path),
                    str(root / "listening.txt"), "--require-read-timeout", "--require-ack-validation",
                ], capture_output=True, text=True)
                result = json.loads(run.stdout)
                self.assertTrue(result["ack_validation_complete"])
                self.assertEqual(run.returncode, 0 if outcome == "timeout" else 1)
                self.assertEqual(result["policy"]["passed"], outcome == "timeout")
                if outcome != "timeout":
                    self.assertIn("no application read timeout", run.stderr)

    def test_connect_only_and_missing_packets_report_all_failures(self):
        root = Path(__file__).resolve().parents[1]
        report = load_socket_report((root / "docs/evidence/macos-2027-01-02/connect.json").read_text())
        result = correlate(report, [])
        policy = evaluate_policy(result, True, require_read_timeout=True)
        self.assertEqual([fail["code"] for fail in policy["failures"]], [
            "evidence_set_not_closed", "ack_validation_incomplete", "read_timeout_not_observed",
        ])
        self.assertFalse(policy["failures"][-1]["details"]["response_report_present"])
        self.assertEqual(len(evaluate_policy(result, True)["failures"]), 2)
