"""Offline replay of the sanitized January macOS run."""

from pathlib import Path
import unittest

from evidence_correlation import correlate, evaluate_policy, load_socket_report
from packet_evidence import classify_flows, parse_tcpdump


EVIDENCE = Path(__file__).resolve().parents[1] / "docs" / "evidence" / "macos-2027-01-02"


class SameRunTests(unittest.TestCase):
    def setUp(self):
        self.headers = (EVIDENCE / "headers.txt").read_text(encoding="utf-8")
        self.events = parse_tcpdump(self.headers)
        self.connect = load_socket_report((EVIDENCE / "connect.json").read_text(encoding="utf-8"))
        self.response = load_socket_report((EVIDENCE / "response.json").read_text(encoding="utf-8"))

    def test_all_packets_accounted_for_by_distinct_reports(self):
        spans = {"listening": (1, 9), "closed": (9, 11), "application_response": (11, 19)}
        for report, expected in (
            (self.connect, [("listening", "handshake"), ("closed", "refusal")]),
            (self.response, [("application_response", "handshake")]),
        ):
            port = report["parameters"]["port"]
            events = [
                event for event in self.events
                if port in (event["source_port"], event["destination_port"])
            ]
            result = correlate(report, classify_flows(events))
            self.assertTrue(evaluate_policy(result, require_ack_validation=True)["passed"])
            rows = result["correlations"]
            self.assertEqual(
                [(row["phase"], row["observed_packet_classification"]) for row in rows],
                expected,
            )
            for row in rows:
                self.assertEqual(row["packet_ack_validation"], "validated")
                self.assertEqual(row["packet_event_line_numbers"], list(range(*spans[row["phase"]])))
        self.assertEqual(len(self.events), 18)
        self.assertEqual(self.response["observations"][0]["response_outcome"], "timeout")

    def test_silent_peer_trace_reports_zero_payload_on_every_packet(self):
        # Strict ACK checks do not establish the case study's payload claim.
        lines = self.headers.splitlines()
        for number in range(11, 19):
            with self.subTest(line=number):
                fields = lines[number - 1].split(",")
                lengths = [
                    field.split() for field in fields if field.lstrip().lower().startswith("length")
                ]
                self.assertEqual(lengths, [["length", "0"]])

    def test_connect_report_alone_leaves_silent_peer_unused(self):
        result = correlate(self.connect, classify_flows(self.events))
        self.assertEqual(result["matched_count"], 2)
        self.assertEqual(result["unused_flow_count"], 1)
        self.assertFalse(result["evidence_complete"])
        self.assertFalse(evaluate_policy(result, require_ack_validation=True)["passed"])
