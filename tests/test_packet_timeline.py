from pathlib import Path
import unittest

from evidence_correlation import correlate, load_socket_report
from packet_evidence import classify_flows, parse_tcpdump


class PacketTimelineTests(unittest.TestCase):
    def setUp(self):
        fixtures = Path(__file__).parent / "fixtures"
        self.report = load_socket_report((fixtures / "read-timeout.json").read_text())
        text = (fixtures / "listening.txt").read_text().replace("12:00:00.000001", "12:00:00.000001010")
        self.flows = classify_flows(parse_tcpdump("# sanitized\n" + text))

    def test_exact_precision_and_line_alignment(self):
        row = correlate(self.report, self.flows)["correlations"][0]
        self.assertEqual(row["packet_event_line_numbers"], [2, 3, 4])
        self.assertEqual(row["packet_event_timestamps"],
                         ["12:00:00.000001010", "12:00:00.000002", "12:00:00.000003"])
        del self.flows[0]["events"][1]["timestamp"]
        times = correlate(self.report, self.flows)["correlations"][0]["packet_event_timestamps"]
        self.assertEqual(len(times), 3)
        self.assertIsNone(times[1])

    def test_unresolved_candidates_do_not_leak_an_attributed_time(self):
        for candidates in ([], self.flows * 2):
            row = correlate(self.report, candidates)["correlations"][0]
            self.assertEqual(row["packet_event_timestamps"], [])
