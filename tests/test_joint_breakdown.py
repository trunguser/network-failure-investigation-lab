from pathlib import Path
import unittest

from evidence_correlation import correlate_reports, load_socket_report
from packet_evidence import classify_flows, parse_tcpdump


class JointBreakdownTests(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1] / "docs/evidence/macos-2027-01-02"
        self.connect = load_socket_report((root / "connect.json").read_text())
        self.response = load_socket_report((root / "response.json").read_text())
        self.flows = classify_flows(parse_tcpdump((root / "headers.txt").read_text()))

    def test_reversed_order_and_missing_read_flow(self):
        result = correlate_reports([self.response, self.connect], self.flows[:2])
        first, second = result["report_summaries"]
        self.assertEqual(first["status_counts"]["missing"], 1)
        self.assertEqual(first["read_summary"]["outcomes"]["timeout"], 1)
        self.assertNotIn("read_summary", second)
        self.assertEqual(second["status_counts"]["matched"], 2)
        for status, count in result["status_counts"].items():
            self.assertEqual(sum(r["status_counts"][status] for r in (first, second)), count)

    def test_no_independent_credit_for_contested_flow(self):
        result = correlate_reports([self.response, self.response], self.flows[2:])
        for item in result["report_summaries"]:
            self.assertEqual(item["status_counts"]["ambiguous"], 1)
            self.assertEqual(item["status_counts"]["matched"], 0)
        self.assertEqual(result["unused_flow_count"], 1)
        self.assertNotIn("report_summaries", correlate_reports([self.response], self.flows))
