import unittest
import subprocess
import sys

from tcp_lab import run, summarize


class LoopbackExperimentTests(unittest.TestCase):
    def test_open_and_closed_phases(self):
        result = run(attempts=3, timeout=1.0)
        self.assertEqual(result["target"], "127.0.0.1")
        self.assertEqual(summarize(result["listening"])["success_count"], 3)
        self.assertEqual(summarize(result["closed"])["errno_distribution"], {"ECONNREFUSED": 3})
        for phase in ("listening", "closed"):
            self.assertEqual([item["attempt_index"] for item in result[phase]], [1, 2, 3])
            self.assertTrue(all(item["phase"] == phase for item in result[phase]))
            self.assertTrue(all(0 < item["source_port"] <= 65535 for item in result[phase]))

    def test_summary_separates_success_and_error_timing(self):
        records = [
            {"outcome": "connected", "errno_name": None, "elapsed_ms": 1.0},
            {"outcome": "connected", "errno_name": None, "elapsed_ms": 3.0},
            {"outcome": "error", "errno_name": "ECONNREFUSED", "elapsed_ms": 100.0},
        ]
        summary = summarize(records)
        self.assertEqual(summary["sample_count"], 3)
        self.assertEqual(summary["success_count"], 2)
        self.assertEqual(summary["error_count"], 1)
        self.assertEqual(summary["errno_distribution"], {"ECONNREFUSED": 1})
        self.assertEqual(summary["timing_by_outcome"]["connected"]["median_ms"], 2.0)
        self.assertEqual(summary["timing_by_outcome"]["connected"]["maximum_ms"], 3.0)

    def test_invalid_cli_parameters_are_rejected(self):
        for option, value in (("--attempts", "0"), ("--timeout", "0"), ("--port", "65536")):
            with self.subTest(option=option, value=value):
                completed = subprocess.run(
                    [sys.executable, "tcp_lab.py", option, value],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(completed.returncode, 0)
                self.assertIn("invalid experiment parameters", completed.stderr)

    def test_invalid_parameters(self):
        for attempts, timeout, port in ((0, 1.0, 0), (1, 0, 0), (1, 1.0, 65536)):
            with self.subTest(attempts=attempts, timeout=timeout, port=port):
                with self.assertRaises(ValueError):
                    run(attempts, timeout, port)


if __name__ == "__main__":
    unittest.main()
