import json
from pathlib import Path
import subprocess
import sys
import unittest

from validate_report import read_timings


class ReadTimingsTests(unittest.TestCase):
    def test_mixed_outcomes_and_missing_values(self):
        rows = [("application_response", dict(response_outcome=name, response_elapsed_ms=ms))
                for name, ms in (("timeout", 4), ("received", 0), ("timeout", 1),
                                 ("not_attempted", None), ("error", 0.25))]
        result = read_timings(rows)
        self.assertEqual(result["not_attempted"], 1)
        groups = result["by_outcome"]
        self.assertEqual(groups["timeout"], {
            "count": 2, "minimum_ms": 1, "median_ms": 2.5, "maximum_ms": 4,
        })
        self.assertEqual(groups["received"]["median_ms"], 0)
        self.assertIsNone(groups["closed"]["median_ms"])
        self.assertEqual(groups["error"]["median_ms"], 0.25)

    def test_cli_rejects_connect_only_and_uses_read_clock(self):
        root = Path(__file__).resolve().parents[1]
        for path, code in (("tests/fixtures/read-timeout.json", 0),
                           ("docs/evidence/macos-2027-01-02/connect.json", 2)):
            run = subprocess.run([sys.executable, "validate_report.py", str(root / path),
                                  "--read-timings"], capture_output=True, text=True)
            self.assertEqual(run.returncode, code)
            if code:
                self.assertIn("requires a response report", run.stderr)
                self.assertEqual(run.stdout, "")
            else:
                groups = json.loads(run.stdout)["read_timings"]["by_outcome"]
                self.assertEqual(groups["timeout"]["median_ms"], 99.9)
