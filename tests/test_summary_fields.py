import json
from pathlib import Path
import unittest

from evidence_correlation import validate_socket_report


class SummaryFieldTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        self.report = json.loads((root / "docs/evidence/macos-2027-01-02/connect.json").read_text())

    def test_nested_timing_and_count_location(self):
        timing = self.report["listening"]["timing_by_outcome"]["connected"]
        timing["sample_count"] = True
        with self.assertRaisesRegex(ValueError, "summary.timing_by_outcome.connected.sample_count"):
            validate_socket_report(self.report)
        timing["sample_count"] = 1
        del timing["minimum_ms"]
        with self.assertRaisesRegex(ValueError, "summary.timing_by_outcome.connected.minimum_ms"):
            validate_socket_report(self.report)

    def test_untrusted_keys_are_never_interpolated(self):
        for malformed in ({"private-marker": 1}, None, [], {"ECONNREFUSED": True}):
            self.report["closed"]["errno_distribution"] = malformed
            with self.assertRaisesRegex(ValueError, "summary.errno_distribution") as error:
                validate_socket_report(self.report)
            self.assertNotIn("private-marker", str(error.exception))
