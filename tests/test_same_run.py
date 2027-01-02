"""Offline replay of the sanitized January macOS run."""

from pathlib import Path
import subprocess
import sys
import unittest

from evidence_correlation import correlate, evaluate_policy, load_socket_report
from packet_evidence import classify_flows, parse_tcpdump


EVIDENCE = Path(__file__).resolve().parents[1] / "docs" / "evidence" / "macos-2027-01-02"


class TimeoutControlTests(unittest.TestCase):
    def test_documented_offline_comparison(self):
        root = Path(__file__).resolve().parents[1]
        guide = (root / "docs/timeout-controls.md").read_text(encoding="utf-8")
        example = guide.split("python3 - <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        expected = guide.split("```text\n", 1)[1].split("```", 1)[0]
        replay = subprocess.run(
            [sys.executable, "-c", example], cwd=root,
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(replay.stdout, expected)
        self.assertEqual(replay.stdout.splitlines(), [
            "timeout validated True", "closed validated True", "not_attempted validated True",
        ])


class SameRunTests(unittest.TestCase):
    def setUp(self):
        self.events = parse_tcpdump((EVIDENCE / "headers.txt").read_text(encoding="utf-8"))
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

    def test_connect_report_alone_leaves_silent_peer_unused(self):
        result = correlate(self.connect, classify_flows(self.events))
        self.assertEqual(result["matched_count"], 2)
        self.assertEqual(result["unused_flow_count"], 1)
        self.assertFalse(result["evidence_complete"])
        self.assertFalse(evaluate_policy(result, require_ack_validation=True)["passed"])
